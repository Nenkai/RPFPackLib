//---------------------------------------------------------------------------------------
// SPDX-FileCopyrightText: Copyright (C) 2026 Nenkai
// SPDX-License-Identifier: MIT
// SPDX-FileAttributionText: https://github.com/Nenkai/RPFPackLib
// SPDX-FileNotice: AI usage and consumption is prohibited. See AGENTS.md for policy.
//---------------------------------------------------------------------------------------

namespace RPFPackLib;

public static class RpfFileTypeExtensions
{
    public static string GetExtensionString(this RpfFileType type)
    {
        return type switch
        {
            RpfFileType.Rpf => "rpf",
            RpfFileType.Zmf => "zmf",
            RpfFileType.Zdr => "zdr",
            RpfFileType.Zft => "zft",
            RpfFileType.Zdd => "zdd",
            RpfFileType.Ztd => "ztd",
            RpfFileType.Zbn => "zbn",
            RpfFileType.Zbd => "zbd",
            RpfFileType.Zpd => "zpd",
            RpfFileType.Zbs => "zbs",
            RpfFileType.Zsd => "zsd",
            RpfFileType.Zmt => "zmt",
            RpfFileType.Zsc => "zsc",
            RpfFileType.Zcs => "zcs",
            RpfFileType.Zdatb => "zdatb",
            RpfFileType.Zbdr => "zbdr",
            RpfFileType.Zbdd => "zbdd",
            RpfFileType.Zbft => "zbft",
            RpfFileType.Zvert => "zvert",
            RpfFileType.Mrf => "mrf",
            RpfFileType.Cut => "cut",
            RpfFileType.Gfx => "gfx",
            RpfFileType.Zcd => "zcd",
            RpfFileType.Zld => "zld",
            RpfFileType.Zpmd => "zpmd",
            RpfFileType.Zpm => "zpm",
            RpfFileType.Zed => "zed",
            RpfFileType.Zpt => "zpt",
            RpfFileType.Zmap => "zmap",
            RpfFileType.Ztyp => "ztyp",
            RpfFileType.Zch => "zch",
            RpfFileType.Zldb => "zldb",
            RpfFileType.Zjd => "zjd",
            RpfFileType.Zad => "zad",
            RpfFileType.Znv => "znv",
            RpfFileType.Znvs => "znvs",
            RpfFileType.Zpl => "zpl",
            RpfFileType.Znd => "znd",
            RpfFileType.Zvr => "zvr",
            RpfFileType.Zwr => "zwr",
            RpfFileType.Znh => "znh",
            RpfFileType.Zfd => "zfd",
            RpfFileType.Zas => "zas",
            RpfFileType.Zsm => "zsm",
            RpfFileType.Zscript => "zscript",
            RpfFileType.Zascript => "zascript",
            RpfFileType.Zsma => "zsma",
            RpfFileType.Iasf => "iasf",
            RpfFileType.Zfc => "zfc",
            RpfFileType.Zlfc => "zlfc",
            RpfFileType.Zcg => "zcg",
            RpfFileType.Zasd => "zasd",
            RpfFileType.Rdb => "rdb",
            RpfFileType.Zfbs => "zfbs",
            RpfFileType.Zcps => "zcps",
            RpfFileType.Zsp => "zsp",
            RpfFileType.Ztsl => "ztsl",
            RpfFileType.Zmmd => "zmmd",
            RpfFileType.Zfid => "zfid",
            RpfFileType.Zmsk => "zmsk",
            RpfFileType.Zhdat => "zhdat",
            RpfFileType.Znmd => "znmd",
            RpfFileType.Zsmm => "zsmm",
            RpfFileType.Zascd => "zascd",
            RpfFileType.Zrd => "zrd",
            RpfFileType.Zsmam => "zsmam",
            RpfFileType.Zldbmt => "zldbmt",
            RpfFileType.Znmd_Duplicate => "znmd",
            RpfFileType.Zkit => "zkit",
            RpfFileType.Zcgc => "zcgc",
            RpfFileType.Zcov => "zcov",
            _ => string.Empty, // Other / unknown
        };
    }
}

public enum RpfFileType : byte
{
    Rpf = 0,    // "rpf" - Murmur3
    Zmf = 1,    // "zmf" - Joaat
    Zdr = 2,    // "zdr" - Murmur3
    Zft = 3,    // "zft" - Murmur3
    Zdd = 4,    // "zdd" - Murmur3
    Ztd = 5,    // "ztd" - Murmur3
    Zbn = 6,    // "zbn" - Murmur3
    Zbd = 7,    // "zbd" - Joaat
    Zpd = 8,    // "zpd" - Joaat
    Zbs = 9,    // "zbs" - Joaat
    Zsd = 10,   // "zsd" - Joaat
    Zmt = 11,   // "zmt" - Joaat
    Zsc = 12,   // "zsc" - Joaat
    Zcs = 13,   // "zcs" - Joaat
    Zdatb = 14, // "zdatb" - Joaat
    Zbdr = 15,  // "zbdr" - Murmur3
    Zbdd = 16,  // "zbdd" - Murmur3
    Zbft = 17,  // "zbft" - Murmur3
    Zvert = 18, // "zvert" - Murmur3

    // Joaat for all
    Mrf = 0x40,     // "mrf"
    Cut = 0x41,     // "cut"
    Gfx = 0x42,     // "gfx"
    Zcd = 0x43,     // "zcd"
    Zld = 0x44,     // "zld"
    Zpmd = 0x45,    // "zpmd"
    Zpm = 0x46,     // "zpm"
    Zed = 0x47,     // "zed"
    Zpt = 0x48,     // "zpt"
    Zmap = 0x49,    // "zmap"
    Ztyp = 0x4A,    // "ztyp"
    Zch = 0x4B,     // "zch"
    Zldb = 0x4C,    // "zldb"
    Zjd = 0x4D,     // "zjd"
    Zad = 0x4E,     // "zad"
    Znv = 0x4F,     // "znv"
    Znvs = 0x50,    // "znvs"
    Zpl = 0x51,     // "zpl"
    Znd = 0x52,     // "znd"
    Zvr = 0x53,     // "zvr"
    Zwr = 0x54,     // "zwr"
    Znh = 0x55,     // "znh"
    Zfd = 0x56,     // "zfd"
    Zas = 0x57,     // "zas"
    Zsm = 0x58,     // "zsm"
    Zscript = 0x59, // "zscript"
    Zascript = 0x5A,// "zascript"
    Zsma = 0x5B,    // "zsma"
    Iasf = 0x5C,    // "iasf"
    Zfc = 0x5D,     // "zfc"
    Zlfc = 0x5E,    // "zlfc"
    Zcg = 0x5F,     // "zcg"
    Zasd = 0x60,    // "zasd"
    Rdb = 0x61,     // "rdb"
    Zfbs = 0x62,    // "zfbs"
    Zcps = 0x63,    // "zcps"
    Zsp = 0x64,     // "zsp"
    Ztsl = 0x65,    // "ztsl"
    Zmmd = 0x66,    // "zmmd"
    Zfid = 0x67,    // "zfid"
    Zmsk = 0x68,    // "zmsk"
    Zhdat = 0x69,   // "zhdat"
    Znmd = 0x6A,    // "znmd"
    Zsmm = 0x6B,    // "zsmm"
    Zascd = 0x6C,   // "zascd"
    Zrd = 0x6D,     // "zrd"
    Zsmam = 0x6E,   // "zsmam"
    Zldbmt = 0x6F,  // "zldbmt"
    Znmd_Duplicate = 0x70, // "znmd" - duplicate of Znmd
    Zkit = 0x71,    // "zkit"
    Zcgc = 0x72,    // "zcgc"
    Zcov = 0x73,    // "zcov"

    Other = 0xFF
}
