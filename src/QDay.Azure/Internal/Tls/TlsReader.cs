// Copyright (c) Sean McDonald
// SPDX-License-Identifier: MIT

using System.Buffers.Binary;

namespace QDay.Azure.Internal.Tls;

/// <summary>Reads the big-endian fields of a TLS message from bytes that came from the network. Every read checks the length first and returns <see langword="false"/> instead of reading past the end.</summary>
internal ref struct TlsReader
{
    private ReadOnlySpan<byte> _data;

    /// <summary>Initializes a new instance of the <see cref="TlsReader"/> struct.</summary>
    /// <param name="data">The bytes to read.</param>
    public TlsReader(ReadOnlySpan<byte> data) => _data = data;

    /// <summary>Gets the number of bytes that are left.</summary>
    public readonly int Remaining => _data.Length;

    /// <summary>Reads one byte.</summary>
    /// <param name="value">The byte.</param>
    /// <returns><see langword="false"/> when no byte is left.</returns>
    public bool TryReadByte(out byte value)
    {
        if (_data.Length < 1)
        {
            value = 0;
            return false;
        }

        value = _data[0];
        _data = _data[1..];
        return true;
    }

    /// <summary>Reads a 16-bit number.</summary>
    /// <param name="value">The number.</param>
    /// <returns><see langword="false"/> when fewer than 2 bytes are left.</returns>
    public bool TryReadUInt16(out ushort value)
    {
        if (_data.Length < 2)
        {
            value = 0;
            return false;
        }

        value = BinaryPrimitives.ReadUInt16BigEndian(_data);
        _data = _data[2..];
        return true;
    }

    /// <summary>Reads a 24-bit number.</summary>
    /// <param name="value">The number.</param>
    /// <returns><see langword="false"/> when fewer than 3 bytes are left.</returns>
    public bool TryReadUInt24(out int value)
    {
        if (_data.Length < 3)
        {
            value = 0;
            return false;
        }

        value = (_data[0] << 16) | (_data[1] << 8) | _data[2];
        _data = _data[3..];
        return true;
    }

    /// <summary>Reads a run of bytes.</summary>
    /// <param name="length">The number of bytes.</param>
    /// <param name="value">The bytes.</param>
    /// <returns><see langword="false"/> when fewer than <paramref name="length"/> bytes are left.</returns>
    public bool TryRead(int length, out ReadOnlySpan<byte> value)
    {
        if (length < 0 || _data.Length < length)
        {
            value = default;
            return false;
        }

        value = _data[..length];
        _data = _data[length..];
        return true;
    }
}
