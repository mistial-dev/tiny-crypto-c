// SPDX-FileCopyrightText: Mistial Dev
// SPDX-License-Identifier: GPL-2.0-or-later
// Select the PIV application and read the CHUID data object.
//     dotnet run -- /absolute/path/to/libtiny-crypto-c-ffi.so
// The stand-in card below lets the program run without a reader. Replace it with the transmit
// call of a PC/SC or NFC binding, and authenticate the object before use.
using System;
using OpenPhysical.TinyCryptoNet;

if (args.Length != 1)
{
    Console.Error.WriteLine("usage: ReadChuid LIBRARY");
    return 2;
}
byte[] apt = Convert.FromHexString("612A4F0BA00000030800001000010079074F05A000000308500A49442D4F6E6520504956"
    + "AC068001270601007F6608020203F802027FFF9000");
try
{
    NativeLibraryLocation.Use(args[0]);
    // The callback writes response data followed by SW1 and SW2 and returns their length.
    using var link = new PivLink((command, response) =>
    {
        byte[] answer = command[1] switch
        {
            0xa4 => apt,
            0xcb => Convert.FromHexString("53030102039000"),
            _ => Convert.FromHexString("6D00")
        };
        answer.CopyTo(response);
        return answer.Length;
    }, exchanges: 8);
    byte[] buffer = new byte[4096];
    link.Select(PivApplication.Piv, buffer);
    int length = link.GetData(Convert.FromHexString("5FC102"), buffer);
    Console.WriteLine($"CHUID object: {Convert.ToHexString(buffer, 0, length)}");
    return 0;
}
catch (PivCardStatusException error)
{
    Console.Error.WriteLine($"The card refused: {error.Message}");
    return 1;
}
catch (NotSupportedException error)
{
    Console.Error.WriteLine($"This library build lacks the PIV card link: {error.Message}");
    return 1;
}
