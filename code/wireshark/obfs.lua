-- obfs.lua — диссектор протокола obfs для Wireshark (SPEC.md; Р-29, Р-34, Р-37).
--
-- Подключение:
--   wireshark -X lua_script:wireshark/obfs.lua -o obfs.keylog:captures/after-keylog.txt -r captures/after.pcap
--   tshark    -X lua_script:wireshark/obfs.lua -o obfs.keylog:captures/after-keylog.txt -r captures/after.pcap -Y obfs
-- или поставить ссылку на файл в ~/.local/lib/wireshark/plugins/ (README, раздел 1).
--
-- Без журнала ключей видно то, что видит любой наблюдатель: тип пакета, сессия,
-- номер пакета, фаза правила. Всё остальное — под шифром, у каждого пакета
-- (Р-37), а какое правило у пакета ДАННЫЕ, в самом пакете не написано (Р-33).
-- С журналом ключей (его пишут прокси, параметр keylog — как SSLKEYLOGFILE у
-- браузеров) диссектор расшифровывает пакеты, узнаёт из СМЕН и ПРИНЯТО правила,
-- распаковывает ДАННЫЕ и отдаёт их штатному разборщику WireGuard.
-- Настройки (Правка → Параметры → Protocols → OBFS): порт сервера, журнал ключей,
-- разбирать ли WireGuard внутри. Путь к журналу можно задать и переменной
-- окружения OBFS_KEYLOG.

-- Файл могут загрузить дважды: из папки личных плагинов и ключом -X, как делают
-- скрипты. Второй раз регистрировать протокол нельзя (Wireshark выдаст ошибку),
-- поэтому повторная загрузка ничего не делает. Все скрипты Lua в Wireshark
-- работают в одном окружении, так что отметка видна обоим.
if OBFS_DISSECTOR_LOADED then return end
OBFS_DISSECTOR_LOADED = true

local obfs = Proto("obfs", "obfs — протокол-обёртка WireGuard")

-- ---- константы протокола (SPEC, разделы 4–6) ----
local HEADER, TAG, NONCE = 9, 16, 24
local OVERHEAD = HEADER + NONCE + 1 + TAG -- 50: столько добавляет пакет, не считая мусора
local TYPES = { [0] = "ДАННЫЕ", [1] = "СМЕНА", [2] = "ПРИНЯТО", [3] = "ОТКАЗ", [4] = "СБРОС" }
local TYPE_NAMES = {
    [0] = "DATA (ДАННЫЕ)", [1] = "CHANGE (СМЕНА)", [2] = "ACCEPT (ПРИНЯТО)",
    [3] = "REJECT (ОТКАЗ)", [4] = "RESET (СБРОС)",
}
local HEADER_NAMES = { [1] = "const (З1)", [2] = "range (З2)", [3] = "mask (З3)" }
local JUNK_NAMES = { [1] = "fixed (М1)", [2] = "random (М2)", [3] = "align (М3)" }
local YES_NO = { [0] = "нет", [1] = "да" }
local HEADER_WORDS = { const = 1, range = 2, mask = 3 }
local JUNK_WORDS = { fixed = 1, random = 2, align = 3 }
-- З1: на что заменяется «T 00 00 00» для каждого типа WireGuard T.
local CONST = { [1] = 0x9E3D52A7, [2] = 0x47C1E80B, [3] = 0xD26F3B94, [4] = 0x5BA8F01E }
local MASK_MULTIPLIER = 0x9E3779B1
local WG_NAMES = {
    [1] = "Handshake Initiation", [2] = "Handshake Response", [3] = "Cookie Reply", [4] = "Transport Data",
}

-- ---- поля (по ним работают фильтры: obfs.type == 1, obfs.session == 0x3f2a0c91) ----
local f = obfs.fields
f.fixed = ProtoField.uint8("obfs.fixed", "Постоянные биты (всегда 0011)", base.HEX, nil, 0xF0)
f.phase = ProtoField.uint8("obfs.phase", "Фаза правила", base.DEC, nil, 0x08)
f.type = ProtoField.uint8("obfs.type", "Тип", base.DEC, TYPE_NAMES, 0x07)
f.session = ProtoField.uint32("obfs.session", "Сессия", base.HEX)
f.seq = ProtoField.uint32("obfs.seq", "Номер пакета", base.DEC)
f.body = ProtoField.bytes("obfs.body", "Тело")
f.junk = ProtoField.bytes("obfs.junk", "Мусор")
f.tag = ProtoField.bytes("obfs.tag", "Тег")
f.nonce = ProtoField.bytes("obfs.nonce", "Nonce (24 байта)")
f.ciphertext = ProtoField.bytes("obfs.ciphertext", "Шифротекст")
f.junk_len = ProtoField.uint8("obfs.junk_len", "Длина мусора", base.DEC)
f.r_num = ProtoField.uint8("obfs.rule.num", "Номер правила", base.DEC)
f.r_header = ProtoField.uint8("obfs.rule.header", "Подмена первых 4 байт", base.DEC, HEADER_NAMES)
f.r_junk = ProtoField.uint8("obfs.rule.junk", "Мусор", base.DEC, JUNK_NAMES)
f.r_reverse = ProtoField.uint8("obfs.rule.reverse", "Реверс", base.DEC, YES_NO)
f.answer_to = ProtoField.uint32("obfs.answer_to", "Ответ на СМЕНУ с номером пакета", base.DEC)
f.used_rule = ProtoField.string("obfs.used_rule", "Правило тела")
f.wg_type = ProtoField.uint8("obfs.wg_type", "Внутри: сообщение WireGuard", base.DEC, WG_NAMES)

local e_no_key = ProtoExpert.new("obfs.no_key", "Под шифром: для разбора нужен журнал ключей этой сессии",
    expert.group.UNDECODED, expert.severity.NOTE)
local e_unknown_rule = ProtoExpert.new("obfs.unknown_rule",
    "Правило неизвестно: в пакете его нет, а СМЕНА этой сессии не расшифрована или не попала в захват",
    expert.group.UNDECODED, expert.severity.NOTE)
local e_bad = ProtoExpert.new("obfs.bad", "Не расшифровывается или не распаковывается",
    expert.group.MALFORMED, expert.severity.WARN)
obfs.experts = { e_no_key, e_unknown_rule, e_bad }

-- ---- настройки ----
obfs.prefs.port = Pref.uint("UDP-порт сервера-прокси", 40000, "Порт, на котором слушает сервер-прокси")
obfs.prefs.keylog = Pref.string("Журнал ключей", "",
    "Файл, который пишут прокси (параметр keylog). Пусто — переменная окружения OBFS_KEYLOG")
obfs.prefs.decode_wg = Pref.bool("Разбирать WireGuard внутри", true,
    "Распаковать тело ДАННЫХ и передать его разборщику WireGuard")

-- ---- правила ----

-- parse_rule: «range random reverse» → {header=2, junk=2, reverse=true}.
-- Так же строго, как ParseRule в rules.go.
local function parse_rule(s)
    local words = {}
    for w in s:gmatch("%S+") do words[#words + 1] = w end
    if #words < 2 or #words > 3 then return nil end
    local r = { header = HEADER_WORDS[words[1]], junk = JUNK_WORDS[words[2]], reverse = false }
    if words[3] == "reverse" then r.reverse = true elseif words[3] then return nil end
    if not r.header or not r.junk then return nil end
    return r
end

-- Короткая запись правила, как в документации: «З2 М3 Р».
local function rule_text(r)
    return string.format("З%d М%d %s", r.header, r.junk, r.reverse and "Р" or "−")
end

-- ---- XChaCha20-Poly1305 (Р-35, Р-37) ----
-- HChaCha20 написан здесь (draft-irtf-cfrg-xchacha), ChaCha20-Poly1305 делает
-- libgcrypt, встроенная в Wireshark.
local function u32le(ba, i)
    return ba:get_index(i) | (ba:get_index(i + 1) << 8) | (ba:get_index(i + 2) << 16) | (ba:get_index(i + 3) << 24)
end
local function rotl(v, n) return ((v << n) | (v >> (32 - n))) & 0xFFFFFFFF end
local function qr(s, a, b, c, d)
    s[a] = (s[a] + s[b]) & 0xFFFFFFFF; s[d] = rotl(s[d] ~ s[a], 16)
    s[c] = (s[c] + s[d]) & 0xFFFFFFFF; s[b] = rotl(s[b] ~ s[c], 12)
    s[a] = (s[a] + s[b]) & 0xFFFFFFFF; s[d] = rotl(s[d] ~ s[a], 8)
    s[c] = (s[c] + s[d]) & 0xFFFFFFFF; s[b] = rotl(s[b] ~ s[c], 7)
end
local function hchacha20(key, nonce16)
    local s = { 0x61707865, 0x3320646e, 0x79622d32, 0x6b206574 } -- «expand 32-byte k»
    for i = 0, 7 do s[#s + 1] = u32le(key, i * 4) end
    for i = 0, 3 do s[#s + 1] = u32le(nonce16, i * 4) end
    for _ = 1, 10 do -- 10 двойных раундов = 20 раундов (индексы с 1)
        qr(s, 1, 5, 9, 13); qr(s, 2, 6, 10, 14); qr(s, 3, 7, 11, 15); qr(s, 4, 8, 12, 16)
        qr(s, 1, 6, 11, 16); qr(s, 2, 7, 12, 13); qr(s, 3, 8, 9, 14); qr(s, 4, 5, 10, 15)
    end
    local out = ByteArray.new()
    out:set_size(32)
    for i, w in ipairs({ s[1], s[2], s[3], s[4], s[13], s[14], s[15], s[16] }) do
        for b = 0, 3 do out:set_index((i - 1) * 4 + b, (w >> (8 * b)) & 0xFF) end
    end
    return out
end

-- sealed_open: проверить тег и расшифровать пакет (SPEC, раздел 4).
-- Возвращает открытый текст (ByteArray: J | тело | мусор) или nil.
local function sealed_open(key, pkt)
    local n = pkt:len()
    if n < OVERHEAD then return nil end
    local nonce = pkt:subset(HEADER, NONCE)
    local c = GcryptCipher.open(GCRY_CIPHER_CHACHA20, GCRY_CIPHER_MODE_POLY1305, 0)
    c:setkey(hchacha20(key, nonce:subset(0, 16)))
    c:setiv(ByteArray.new("00000000") .. nonce:subset(16, 8))
    c:authenticate(pkt:subset(0, HEADER))
    local plain = c:decrypt(nil, pkt:subset(HEADER + NONCE, n - HEADER - NONCE - TAG))
    if c:checktag(pkt:subset(n - TAG, TAG)) ~= 0 then return nil end
    return plain
end

-- ---- журнал ключей ----
-- Строка: OBFS_SESSION <сессия> <ключ шифра клиент→сервер> <сервер→клиент> <правило 0>
local keylog, keylog_size = {}, -1
local function load_keylog()
    local path = obfs.prefs.keylog
    if path == "" then path = os.getenv("OBFS_KEYLOG") or "" end
    if path == "" then return end
    local fh = io.open(path, "r")
    if not fh then return end
    local data = fh:read("a")
    fh:close()
    if #data == keylog_size then return end -- файл не менялся
    keylog_size = #data
    for line in data:gmatch("[^\n]+") do
        local sid, cs, sc, rest = line:match("^OBFS_SESSION (%x+) (%x+) (%x+) (.+)$")
        if sid then
            keylog[tonumber(sid, 16)] = { cs = ByteArray.new(cs), sc = ByteArray.new(sc), rule0 = parse_rule(rest) }
        end
    end
end
local function keys_for(sid)
    if not keylog[sid] then load_keylog() end -- живой захват: журнал дописывается
    return keylog[sid]
end

-- ---- распаковка пакета WireGuard (SPEC, раздел 6) ----
-- restore: снять реверс и восстановить первые 4 байта. Возвращает ByteArray с
-- пакетом WireGuard и его тип или nil.
local function restore(body, rule, seq)
    local n = body:len()
    if n < 4 then return nil end
    local out = ByteArray.new()
    out:set_size(n)
    for i = 0, n - 1 do
        out:set_index(i, body:get_index(rule.reverse and (n - 1 - i) or i))
    end
    local v = (out:get_index(0) << 24) | (out:get_index(1) << 16) | (out:get_index(2) << 8) | out:get_index(3)
    local t
    if rule.header == 1 then
        for k, c in pairs(CONST) do
            if c == v then t = k end
        end
    elseif rule.header == 2 then
        local top = v >> 28
        if top >= 4 then t = 4 elseif top >= 1 then t = top end
    else
        local x = v ~ ((seq * MASK_MULTIPLIER) & 0xFFFFFFFF)
        if (x & 0x00FFFFFF) == 0 and (x >> 24) >= 1 and (x >> 24) <= 4 then t = x >> 24 end
    end
    if not t then return nil end
    out:set_index(0, t)
    out:set_index(1, 0)
    out:set_index(2, 0)
    out:set_index(3, 0)
    return out, t
end

-- ---- состояние разбора ----
-- Wireshark проходит по кадрам несколько раз и в любом порядке (щелчок по кадру
-- — новый разбор), поэтому правила копим только при первом, последовательном
-- проходе (pinfo.visited == false), а для каждого кадра запоминаем, что о нём
-- узнали.
local sessions -- [сессия] = { cur, prev = {num, rule}; proposed = {[num] = rule}; lost = true, если ПРИНЯТО не расшифровать }
local frames   -- [номер кадра] = { slot = {num, rule} } или { control = {num, rule} }
function obfs.init()
    sessions, frames = {}, {}
    keylog_size = -1
end

local function session_state(sid)
    sessions[sid] = sessions[sid] or { proposed = {} }
    return sessions[sid]
end

-- Каким правилом упакованы ДАННЫЕ фазы phase (SPEC, 7.3). Диссектор ведёт по
-- сессии то же, что прокси: текущее правило (cur) и предыдущее (prev).
--   1) фаза текущего — текущее;
--   2) фаза следующего предложенного — переход на него. Так делает и клиент: ДАННЫЕ
--      по новому правилу — тоже подтверждение, а ПРИНЯТО могло не попасть в
--      захват. Пока старое правило принимается, новых смен клиент не предлагает,
--      так что ДАННЫЕ этой фазы после СМЕНЫ — уже по новому правилу;
--   3) фаза предыдущего — предыдущее (оно ещё принимается).
-- Правило 0 — из журнала ключей. Если ПРИНЯТО этой сессии не расшифровалось,
-- какое правило теперь, неизвестно (st.lost).
local function rule_for(st, phase, rule0)
    if st.lost then return nil end
    if not st.cur then
        if not rule0 then return nil end
        st.cur = { num = 0, rule = rule0 }
    end
    if st.cur.num % 2 == phase then return st.cur end
    local next_num = (st.cur.num + 1) % 256
    local nxt = st.proposed[next_num]
    if nxt then
        st.prev, st.cur = st.cur, { num = next_num, rule = nxt }
        return st.cur
    end
    if st.prev and st.prev.num % 2 == phase then return st.prev end
    return nil
end

local wg_dissector = Dissector.get("wg")

-- ---- разбор ----
function obfs.dissector(tvb, pinfo, tree)
    local len = tvb:len()
    if len < HEADER then return 0 end
    local b0 = tvb(0, 1):uint()
    local typ, phase = b0 & 0x07, (b0 >> 3) & 1
    if (b0 & 0xF0) ~= 0x30 or typ > 4 or (typ ~= 0 and phase ~= 0) then return 0 end -- не obfs
    local sid = tvb(1, 4):uint()
    local seq = tvb(5, 4):uint()
    local to_server = pinfo.dst_port == obfs.prefs.port
    local keys = keys_for(sid)
    local key = keys and (to_server and keys.cs or keys.sc)
    local rule0 = keys and keys.rule0

    pinfo.cols.protocol = "OBFS"
    local t = tree:add(obfs, tvb(), "obfs, " .. TYPES[typ])
    local hdr = t:add(tvb(0, HEADER), "Заголовок")
    hdr:add(f.fixed, tvb(0, 1))
    if typ == 0 then hdr:add(f.phase, tvb(0, 1)) end
    hdr:add(f.type, tvb(0, 1))
    hdr:add(f.session, tvb(1, 4))
    hdr:add(f.seq, tvb(5, 4))

    local info = string.format("%-7s с=%08x №%-4d", TYPES[typ], sid, seq)
    if typ == 0 then info = info .. " ф=" .. phase end

    -- Всё после заголовка — под шифром (Р-37): nonce, шифротекст, тег. С ключом
    -- расшифровываем и размечаем открытый текст: длина мусора, тело, мусор.
    local ptvb, body_len, body_item
    if len < OVERHEAD then -- короче самого короткого пакета
        t:add_proto_expert_info(e_bad)
        pinfo.cols.info = info
        return len
    end
    t:add(f.nonce, tvb(HEADER, NONCE))
    t:add(f.ciphertext, tvb(HEADER + NONCE, len - HEADER - NONCE - TAG))
    t:add(f.tag, tvb(len - TAG, TAG)):append_text(" (Poly1305)")
    if not key then
        t:add_proto_expert_info(e_no_key)
    else
        local plain = sealed_open(key, tvb():bytes())
        if not plain then
            t:add_proto_expert_info(e_bad)
        else
            ptvb = plain:tvb("Расшифровано")
            local j = ptvb(0, 1):uint()
            local sub = t:add(ptvb(), "Расшифровано (XChaCha20-Poly1305)")
            sub:add(f.junk_len, ptvb(0, 1))
            body_len = plain:len() - 1 - j
            if body_len < 0 then
                t:add_proto_expert_info(e_bad)
                ptvb = nil
            else
                body_item = body_len > 0 and sub:add(f.body, ptvb(1, body_len)) or sub
                if j > 0 then sub:add(f.junk, ptvb(1 + body_len, j)) end
            end
        end
    end

    if typ ~= 0 then
        -- Служебный пакет. Тело СМЕНЫ — 4 байта (номер и правило), ПРИНЯТО и
        -- ОТКАЗА — 8 (ещё номер пакета СМЕНЫ, на которую ответ).
        local ok_body = ptvb and ((typ == 1 and body_len == 4) or ((typ == 2 or typ == 3) and body_len == 8))
        if not pinfo.visited then
            local st = session_state(sid)
            local ctl
            if ok_body then
                local r = { header = ptvb(2, 1):uint(), junk = ptvb(3, 1):uint(), reverse = ptvb(4, 1):uint() == 1 }
                ctl = { num = ptvb(1, 1):uint(), rule = r }
                if typ == 1 then st.proposed[ctl.num] = r end
                if typ == 2 and not (st.cur and st.cur.num == ctl.num) then
                    -- переход по ПРИНЯТО (если ДАННЫЕ его ещё не показали)
                    st.prev, st.cur = st.cur or (rule0 and { num = 0, rule = rule0 }), ctl
                end
                if typ == 3 then st.proposed[ctl.num] = nil end
            elseif typ == 2 then
                st.lost = true -- ПРИНЯТО не расшифровать: какое правило теперь, неизвестно
            end
            frames[pinfo.number] = { control = ctl }
        end
        local fr = frames[pinfo.number]
        if fr and fr.control and ok_body then
            body_item:add(f.r_num, ptvb(1, 1))
            body_item:add(f.r_header, ptvb(2, 1))
            body_item:add(f.r_junk, ptvb(3, 1))
            body_item:add(f.r_reverse, ptvb(4, 1))
            info = info .. string.format(" правило %d = %s", fr.control.num, rule_text(fr.control.rule))
            if typ ~= 1 then
                body_item:add(f.answer_to, ptvb(5, 4))
                info = info .. string.format(" (на СМЕНУ №%d)", ptvb(5, 4):uint())
            end
        elseif not key then
            info = info .. " (под шифром)"
        end
        pinfo.cols.info = info
        return len
    end

    -- ДАННЫЕ: номера правила в пакете нет, только фаза (Р-33). Правило узнаём
    -- из расшифрованных СМЕН и ПРИНЯТО этой сессии.
    if not ptvb then
        pinfo.cols.info = info .. (key and "" or " (под шифром)")
        return len
    end
    if not pinfo.visited then
        frames[pinfo.number] = { slot = rule_for(session_state(sid), phase, rule0) }
    end
    local slot = frames[pinfo.number] and frames[pinfo.number].slot
    if not slot then
        t:add_proto_expert_info(e_unknown_rule)
        pinfo.cols.info = info .. " (правило неизвестно)"
        return len
    end
    local rule = slot.rule
    t:add(f.used_rule, tvb(0, 1), string.format("№%d = %s", slot.num, rule_text(rule)))
    info = info .. string.format(" правило %d [%s]", slot.num, rule_text(rule))
    local wg, wg_type = restore(ptvb(1, body_len):bytes(), rule, seq)
    if not wg then
        t:add_proto_expert_info(e_bad)
    elseif obfs.prefs.decode_wg then
        t:add(f.wg_type, tvb(0, 1), wg_type)
        -- Восстановленный пакет WireGuard — отдельная вкладка байтов внизу
        -- окна Wireshark; разбирает его штатный диссектор WireGuard.
        wg_dissector:call(wg:tvb("WireGuard (распакован)"), pinfo, tree)
        pinfo.cols.protocol = "OBFS"
        info = info .. " → " .. WG_NAMES[wg_type]
    end
    pinfo.cols.info = info
    return len
end

-- Регистрация на порту сервера-прокси: пакеты в обе стороны (порт отправителя
-- или получателя). При смене порта в настройках — перерегистрация.
local udp_table = DissectorTable.get("udp.port")
local registered_port
local function register()
    if registered_port then udp_table:remove(registered_port, obfs) end
    registered_port = obfs.prefs.port
    udp_table:add(registered_port, obfs)
end
function obfs.prefs_changed()
    keylog_size = -1
    register()
end
register()
