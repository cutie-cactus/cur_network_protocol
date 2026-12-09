-- obfs.lua — диссектор протокола obfs для Wireshark (SPEC.md; Р-29).
--
-- Подключение:
--   wireshark -X lua_script:wireshark/obfs.lua -r captures/after.pcap
--   tshark    -X lua_script:wireshark/obfs.lua -r captures/after.pcap -Y obfs
-- или скопировать файл в ~/.local/lib/wireshark/plugins/.
--
-- Что показывает:
--   - поля заголовка: версия, тип, правило, сессия, номер пакета, длина мусора;
--   - у СМЕНЫ, ПРИНЯТО и ОТКАЗА — какое правило предложено;
--   - у ДАННЫХ — по какому правилу упаковано тело. Правило диссектор узнаёт
--     из пакетов СМЕНА этой же сессии (правило 0 — из настроек). Зная правило,
--     он распаковывает тело и отдаёт его штатному разборщику WireGuard: видно,
--     какое сообщение WireGuard лежит внутри.
-- Настройки (Правка → Параметры → Protocols → OBFS): порт сервера, правило 0,
-- разбирать ли WireGuard внутри.

-- Файл могут загрузить дважды: из папки личных плагинов и ключом -X, как делают
-- скрипты. Второй раз регистрировать протокол нельзя (Wireshark выдаст ошибку),
-- поэтому повторная загрузка ничего не делает. Все скрипты Lua в Wireshark
-- работают в одном окружении, так что отметка видна обоим.
if OBFS_DISSECTOR_LOADED then return end
OBFS_DISSECTOR_LOADED = true

local obfs = Proto("obfs", "obfs — протокол-обёртка WireGuard")

-- ---- константы протокола (SPEC, разделы 4–6) ----
local HEADER, TAG = 11, 16
local TYPES = { [0] = "ДАННЫЕ", [1] = "СМЕНА", [2] = "ПРИНЯТО", [3] = "ОТКАЗ", [4] = "СБРОС" }
local TYPE_NAMES = {
    [0] = "DATA (ДАННЫЕ)", [1] = "CHANGE (СМЕНА)", [2] = "ACCEPT (ПРИНЯТО)",
    [3] = "REJECT (ОТКАЗ)", [4] = "RESET (СБРОС)",
}
local HEADER_NAMES = { [1] = "const (З1)", [2] = "range (З2)", [3] = "mask (З3)" }
local JUNK_NAMES = { [1] = "fixed (М1)", [2] = "random (М2)", [3] = "align (М3)" }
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
f.version = ProtoField.uint8("obfs.version", "Версия", base.DEC, nil, 0xF0)
f.type = ProtoField.uint8("obfs.type", "Тип", base.DEC, TYPE_NAMES, 0x0F)
f.rule = ProtoField.uint8("obfs.rule", "Правило №", base.DEC)
f.session = ProtoField.uint32("obfs.session", "Сессия", base.HEX)
f.seq = ProtoField.uint32("obfs.seq", "Номер пакета", base.DEC)
f.junk_len = ProtoField.uint8("obfs.junk_len", "Длина мусора", base.DEC)
f.body = ProtoField.bytes("obfs.body", "Тело")
f.junk = ProtoField.bytes("obfs.junk", "Мусор")
f.tag = ProtoField.bytes("obfs.tag", "Тег HMAC-SHA256 (16 байт)")
f.r_header = ProtoField.uint8("obfs.rule.header", "Подмена первых 4 байт", base.DEC, HEADER_NAMES)
f.r_junk = ProtoField.uint8("obfs.rule.junk", "Мусор", base.DEC, JUNK_NAMES)
f.r_reverse = ProtoField.uint8("obfs.rule.reverse", "Реверс", base.DEC, { [0] = "нет", [1] = "да" })
f.used_rule = ProtoField.string("obfs.used_rule", "Правило тела")
f.wg_type = ProtoField.uint8("obfs.wg_type", "Внутри: сообщение WireGuard", base.DEC, WG_NAMES)

local e_unknown_rule = ProtoExpert.new("obfs.unknown_rule", "Правило неизвестно: СМЕНА этой сессии не попала в захват",
    expert.group.UNDECODED, expert.severity.NOTE)
local e_bad_body = ProtoExpert.new("obfs.bad_body", "Тело не распаковывается этим правилом",
    expert.group.MALFORMED, expert.severity.WARN)
obfs.experts = { e_unknown_rule, e_bad_body }

-- ---- настройки ----
obfs.prefs.port = Pref.uint("UDP-порт сервера-прокси", 40000, "Порт, на котором слушает сервер-прокси")
obfs.prefs.rule0 = Pref.string("Правило 0", "range random", "Как в конфиге прокси: «подмена мусор [reverse]»")
obfs.prefs.decode_wg = Pref.bool("Разбирать WireGuard внутри", true,
    "Распаковать тело ДАННЫХ и передать его разборщику WireGuard")

-- ---- правила ----

-- parse_rule: «range random reverse» → {header=2, junk=2, reverse=false}.
local function parse_rule(s)
    local words = {}
    for w in s:gmatch("%S+") do words[#words + 1] = w end
    -- Так же строго, как ParseRule в rules.go: два слова или три, третье — reverse.
    if #words < 2 or #words > 3 or (words[3] and words[3] ~= "reverse") then return nil end
    local r = { header = HEADER_WORDS[words[1]], junk = JUNK_WORDS[words[2]], reverse = words[3] == "reverse" }
    if not r.header or not r.junk then return nil end
    return r
end

-- Короткая запись правила, как в документации: «З2 М3 Р».
local function rule_text(r)
    return string.format("З%d М%d %s", r.header, r.junk, r.reverse and "Р" or "−")
end

-- Состояние разбора. Wireshark проходит по кадрам несколько раз и в любом
-- порядке (щелчок по кадру — новый разбор), поэтому правила копим только при
-- первом, последовательном проходе (pinfo.visited == false), а для каждого
-- кадра ДАННЫХ запоминаем, каким правилом он упакован.
local session_rules -- [сессия][номер правила] = правило (из СМЕНЫ/ПРИНЯТО)
local frame_rule    -- [номер кадра] = правило
function obfs.init()
    session_rules, frame_rule = {}, {}
end

-- restore: снять реверс и восстановить первые 4 байта (SPEC, раздел 6).
-- Возвращает ByteArray с пакетом WireGuard и его тип или nil.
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

local wg_dissector = Dissector.get("wg")

-- ---- разбор ----
function obfs.dissector(tvb, pinfo, tree)
    local len = tvb:len()
    if len < HEADER + TAG then return 0 end
    local b0 = tvb(0, 1):uint()
    local typ = b0 & 0x0F
    if (b0 >> 4) ~= 3 or typ > 4 then return 0 end -- не obfs
    local rule_num = tvb(1, 1):uint()
    local session = tvb(2, 4):uint()
    local seq = tvb(6, 4):uint()
    local jlen = tvb(10, 1):uint()
    if jlen > len - HEADER - TAG then return 0 end
    local body_len = len - HEADER - TAG - jlen

    pinfo.cols.protocol = "OBFS"
    local t = tree:add(obfs, tvb(), "obfs, " .. TYPES[typ])
    local hdr = t:add(tvb(0, HEADER), "Заголовок")
    hdr:add(f.version, tvb(0, 1))
    hdr:add(f.type, tvb(0, 1))
    hdr:add(f.rule, tvb(1, 1))
    hdr:add(f.session, tvb(2, 4))
    hdr:add(f.seq, tvb(6, 4))
    hdr:add(f.junk_len, tvb(10, 1))
    local body_item = body_len > 0 and t:add(f.body, tvb(HEADER, body_len)) or nil
    if jlen > 0 then t:add(f.junk, tvb(HEADER + body_len, jlen)) end
    t:add(f.tag, tvb(len - TAG, TAG))

    local info = string.format("%-7s с=%08x №%-4d", TYPES[typ], session, seq)

    if typ >= 1 and typ <= 3 and body_len == 3 then
        -- СМЕНА, ПРИНЯТО, ОТКАЗ: в теле — правило.
        local r = { header = tvb(HEADER, 1):uint(), junk = tvb(HEADER + 1, 1):uint(), reverse = tvb(HEADER + 2, 1):uint() == 1 }
        body_item:add(f.r_header, tvb(HEADER, 1))
        body_item:add(f.r_junk, tvb(HEADER + 1, 1))
        body_item:add(f.r_reverse, tvb(HEADER + 2, 1))
        body_item:append_text(string.format(" (правило №%d = %s)", rule_num, rule_text(r)))
        -- Запоминаем предложенное правило: ДАННЫЕ по нему пойдут после ПРИНЯТО.
        -- ОТКАЗанное не мешает: клиент по нему не шлёт, а следующая СМЕНА с
        -- тем же номером перезапишет запись.
        if not pinfo.visited and typ ~= 3 then
            session_rules[session] = session_rules[session] or {}
            session_rules[session][rule_num] = r
        end
        info = info .. string.format(" правило %d = %s", rule_num, rule_text(r))
    elseif typ == 0 then
        -- ДАННЫЕ: какое правило? Правило 0 — из настроек, остальные — из СМЕН.
        if not pinfo.visited then
            local r = session_rules[session] and session_rules[session][rule_num]
            if rule_num == 0 then r = parse_rule(obfs.prefs.rule0) end
            frame_rule[pinfo.number] = r or false
        end
        local r = frame_rule[pinfo.number]
        info = info .. string.format(" правило %d", rule_num)
        if not r then
            t:add_proto_expert_info(e_unknown_rule)
        else
            t:add(f.used_rule, tvb(1, 1), string.format("№%d = %s", rule_num, rule_text(r)))
            info = info .. " [" .. rule_text(r) .. "]"
            local wg, wg_type = restore(tvb(HEADER, body_len):bytes(), r, seq)
            if not wg then
                t:add_proto_expert_info(e_bad_body)
            elseif obfs.prefs.decode_wg then
                t:add(f.wg_type, tvb(HEADER, body_len), wg_type)
                -- Восстановленный пакет WireGuard — отдельная вкладка байтов внизу
                -- окна Wireshark; разбирает его штатный диссектор WireGuard.
                wg_dissector:call(wg:tvb("WireGuard (распакован)"), pinfo, tree)
                pinfo.cols.protocol = "OBFS"
                info = info .. " → " .. WG_NAMES[wg_type]
            end
        end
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
function obfs.prefs_changed() register() end
register()
