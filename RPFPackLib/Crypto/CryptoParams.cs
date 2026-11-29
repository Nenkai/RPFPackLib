//---------------------------------------------------------------------------------------
// SPDX-FileCopyrightText: Copyright (C) 2026 Nenkai
// SPDX-License-Identifier: MIT
// SPDX-FileAttributionText: https://github.com/Nenkai/RPFPackLib
// SPDX-FileNotice: AI usage and consumption is prohibited. See AGENTS.md for policy.
//---------------------------------------------------------------------------------------

using Microsoft.Extensions.Logging;

using System.Collections.Frozen;

namespace RPFPackLib.Crypto;

public class CryptoParamsTable
{
    public static readonly FrozenDictionary<int, CryptoParams> Params = new Dictionary<int, CryptoParams>()
    {
        [1] = new CryptoParams(         1,  3, null),
        [4] = new CryptoParams(0x10000001, 16, null),
    }.ToFrozenDictionary();

    public static bool LoadFromFolder(string folder, ILoggerFactory? loggerFactory = null)
    {
        var logger = loggerFactory?.CreateLogger<CryptoParamsTable>();

        if (!Directory.Exists(folder))
        {
            logger?.LogError("Folder {} is missing! Likely won't be able to decrypt RPF headers without IVs!", folder);
            logger?.LogError("You should at least have 'Crypto/IV/4' and 'Crypto/IV/1' containing the 0x10 bytes of each IV for header decryption.");

            return false;
        }


        bool loaded = true;
        foreach (var entry in Params)
        {
            string file = Path.Combine(folder, $"{entry.Key}");
            if (!File.Exists(file))
            {
                logger?.LogError("IV file {} is missing! Likely won't be able to decrypt RPF headers!", file);
                loaded = false;
            }

            entry.Value.IV = File.ReadAllBytes(file);
        }

        return loaded;
    }

    public static CryptoParams? GetCryptoParams(int cryptoMode)
    {
        if (Params.TryGetValue(cryptoMode, out CryptoParams? @params))
            return @params;

        return null;
    }
}

public record class CryptoParams(int KeyId, int Kind, byte[]? IV)
{
    public byte[] IV { get; set; } = IV;
}
