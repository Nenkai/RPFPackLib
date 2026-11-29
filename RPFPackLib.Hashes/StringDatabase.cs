//---------------------------------------------------------------------------------------
// SPDX-FileCopyrightText: Copyright (C) 2026 Nenkai
// SPDX-License-Identifier: MIT
// SPDX-FileAttributionText: https://github.com/Nenkai/RPFPackLib
// SPDX-FileNotice: AI usage and consumption is prohibited. See AGENTS.md for policy.
//---------------------------------------------------------------------------------------

using NenTools.IO.Hashing;

namespace RPFPackLib.Hashes;

public class StringDatabase
{
    const string Path = "hashes.txt";

    public static Dictionary<ulong, string> Strings { get; private set; } = [];
    public static bool Initted { get; private set; }

    public static void Load()
    {
        Strings.Clear();

        if (File.Exists(Path))
        {
            using var sr = new StreamReader(Path);
            while (!sr.EndOfStream)
            {
                string? str = sr.ReadLine();
                if (string.IsNullOrWhiteSpace(str))
                    continue;

                ulong hash = MurmurHash3.HashPath_x64(str);
                Strings.TryAdd(hash, str);
            }
        }

        Initted = true;
    }
}
