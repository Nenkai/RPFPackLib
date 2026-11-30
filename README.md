# RPFPackLib

A simple RPF handler/library/extractor for RPF9 files in C#.

Provided entirely slop-free and with readable and researched code, unlike most if not *all* other tools/repos on github targetting RPF9 at the time of writing.

All of the research has been made through static analysis only.

NOTE: **No crypto keys are provided. You are to find them yourself.** Follow the instructions when launching the CLI for the first time. This is mainly provided for reference purposes.

## Usage

This is a command line utility, and a library.

To extract all files in a RPF file: `extract-all -i <path to rpf file>`

## TODO

* Figure out why the RSA signature for the header does not match.
* Figure out how to create the RSC8 header properly for files that requires it.
* Figure out additional file sections.

## Building

.NET SDK 11.0.
