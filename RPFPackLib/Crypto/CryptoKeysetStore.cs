//---------------------------------------------------------------------------------------
// SPDX-FileCopyrightText: Copyright (C) 2026 Nenkai
// SPDX-License-Identifier: MIT
// SPDX-FileAttributionText: https://github.com/Nenkai/RPFPackLib
// SPDX-FileNotice: AI usage and consumption is prohibited. See AGENTS.md for policy.
//---------------------------------------------------------------------------------------

using Microsoft.Extensions.Logging;

namespace RPFPackLib.Crypto;

public class CryptoKeysetStore
{
    public static Dictionary<(int Type, int Id), CryptoKeyset> Keysets = [];

    public static void LoadFromFolder(string folder, ILoggerFactory? loggerFactory)
    {
        var logger = loggerFactory?.CreateLogger<CryptoKeysetStore>();

        if (!Directory.Exists(folder))
        {
            logger?.LogError("Crypto keys appear to be missing in 'Crypto/Keys/'!");
            logger?.LogError("They should follow this format, without an extension:");
            logger?.LogError("- Crypto/Keys/0C302000000");
            logger?.LogError("- Crypto/Keys/102000000");
            logger?.LogError("- Crypto/Keys/1000001A02000000");
            return;
        }

        foreach (var file in Directory.GetFiles(folder))
        {
            string fileName = Path.GetFileNameWithoutExtension(file);
            ulong fileValue = ulong.Parse(fileName, System.Globalization.NumberStyles.HexNumber);
            int type = (int)(fileValue >> 24) & 0xFF;
            int id = (int)(fileValue >> 32);

            var blob = File.ReadAllBytes(file);
            CryptoKeyset keyset = CryptoKeyset.Parse(blob);

            Keysets[(type, id)] = keyset;

            logger?.LogDebug("Registered key (type: {}, id: {:X}, size: 0x{:X}) from {fileName}", type, id, blob.Length, file);
        }
    }
}