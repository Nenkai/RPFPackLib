//---------------------------------------------------------------------------------------
// SPDX-FileCopyrightText: Copyright (C) 2026 Nenkai
// SPDX-License-Identifier: MIT
// SPDX-FileAttributionText: https://github.com/Nenkai/RPFPackLib
// SPDX-FileNotice: AI usage and consumption is prohibited. See AGENTS.md for policy.
//---------------------------------------------------------------------------------------

using Microsoft.Extensions.Logging;

using NLog.Extensions.Logging;

using RPFPackLib.Crypto;
using RPFPackLib.Crypto.TransformIT;

using System.CommandLine;
using System.Diagnostics.CodeAnalysis;

namespace RPFPackLib.CLI;

internal class Program
{
    public const string Version = "1.0.0";

    private static ILoggerFactory _loggerFactory;
    private static ILogger _logger;

    static Program()
    {
        _loggerFactory = LoggerFactory.Create(builder => builder.AddNLog());
        _logger = _loggerFactory.CreateLogger<Program>();
    }

    static async Task<int> Main(string[] args)
    {
        Console.WriteLine("-----------------------------------------");
        Console.WriteLine($"- RPFPackLib.CLI {Version} by Nenkai");
        Console.WriteLine("-----------------------------------------");
        Console.WriteLine("- https://github.com/Nenkai");
        Console.WriteLine("- https://twitter.com/Nenkaai");
        Console.WriteLine("-----------------------------------------");
        Console.WriteLine("");

        LoadTFITWhiteboxes();
        CryptoKeysetStore.LoadFromFolder(@"Crypto/Keys", _loggerFactory);
        CryptoParamsTable.LoadFromFolder(@"Crypto/IV", _loggerFactory);

        var extractAllCommand = new Command("extract-all", "Extracts all assets in the catalog/archive files.")
        {
            new Option<FileInfo>("--input", aliases: ["-i"]) { Required = true, Description = "Input rpf file." },
            new Option<string?>("--output", aliases: ["-o"]) { Description = "Output directory." },
        };
        extractAllCommand.SetAction(ExtractAll);

        var rootCommand = new RootCommand("RPFPackFile by Nenkai")
        {
            extractAllCommand,
        };

        return await rootCommand.Parse(args).InvokeAsync();
    }


    private static void ExtractAll(ParseResult parseResult)
    {
        FileInfo inputFile = parseResult.GetValue<FileInfo>("--input")!;

        if (!inputFile.Exists)
        {
            _logger.LogError("Input rpf file must be specified.");
            return;
        }

        if (!GetOutputPath(parseResult, inputFile, out string? outputPath))
            return;

        try
        {
            using var rpf = PackFile9.Open(inputFile.FullName, _loggerFactory);
            rpf.ExtractAll(outputPath);
        }
        catch (Exception e)
        {
            _logger.LogError(e, "Failed to extract all files");
        }
    }

    private static bool GetOutputPath(ParseResult parseResult, FileInfo inputFile, [NotNullWhen(true)] out string? outputPath)
    {
        outputPath = parseResult.GetValue<string>("--output");
        if (!string.IsNullOrEmpty(outputPath) && !Directory.Exists(outputPath))
        {
            _logger.LogError("Provided output path '{}' does not exist.", outputPath);
            return false;
        }

        if (string.IsNullOrWhiteSpace(outputPath))
        {
            var dirName = inputFile.DirectoryName;
            if (dirName is not null)
                outputPath = Path.Combine(dirName, $"{Path.GetFileNameWithoutExtension(inputFile.FullName)}_extracted");
            else
                outputPath = inputFile.FullName ?? "extracted";
        }

        return true;
    }

    private static void LoadTFITWhiteboxes()
    {
        if (File.Exists(@"Crypto\Tables\tfit_table16.bin"))
            TFITWhitebox<TFITWhiteboxCbcAes>.LoadFromFiles(@"Crypto\Tables\tfit_table16.bin", @"Crypto\Tables\tfit_rounds16.bin");
        else
            _logger.LogError("Key round tables (tfit_table16.bin & tfit_rounds16.bin) are missing in 'Crypto/Tables/'!");

        if (File.Exists(@"Crypto\Tables\tfit_table17.bin"))
            TFITWhitebox<TFITWhiteboxCtrAes>.LoadFromFiles(@"Crypto\Tables\tfit_table17.bin", @"Crypto\Tables\tfit_rounds17.bin");
        else
            _logger.LogError("Key round tables (tfit_table17.bin & tfit_rounds17.bin) are missing in 'Crypto/Tables/'!");
    }
}
