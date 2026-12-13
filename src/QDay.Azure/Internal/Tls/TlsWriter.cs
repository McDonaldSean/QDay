// Copyright (c) Sean McDonald
// SPDX-License-Identifier: MIT

using System.Buffers.Binary;

namespace QDay.Azure.Internal.Tls;

/// <summary>
/// Writes the big-endian fields of a TLS message into a buffer of fixed size. Every write is bounds-checked by the span; a vector is written with its length in front, which is filled in when
/// the vector ends (<see cref="BeginVector"/> and <see cref="EndVector"/>).
/// </summary>
internal ref struct TlsWriter
{
    private readonly Span<byte> _buffer;

    /// <summary>Initializes a new instance of the <see cref="TlsWriter"/> struct.</summary>
    /// <param name="buffer">The buffer to write into.</param>
    public TlsWriter(Span<byte> buffer) => _buffer = buffer;

    /// <summary>Gets the number of bytes written.</summary>
    public int Length { get; private set; }

    /// <summary>Copies what was written.</summary>
    /// <returns>The bytes written so far.</returns>
    public readonly byte[] ToArray() => _buffer[..Length].ToArray();

    /// <summary>Writes one byte.</summary>
    /// <param name="value">The byte.</param>
    public void WriteByte(byte value) => _buffer[Length++] = value;

    /// <summary>Writes a 16-bit number.</summary>
    /// <param name="value">The number.</param>
    public void WriteUInt16(ushort value)
    {
        BinaryPrimitives.WriteUInt16BigEndian(_buffer[Length..], value);
        Length += 2;
    }

    /// <summary>Writes bytes.</summary>
    /// <param name="value">The bytes.</param>
    public void WriteBytes(ReadOnlySpan<byte> value)
    {
        value.CopyTo(_buffer[Length..]);
        Length += value.Length;
    }

    /// <summary>Starts a vector whose length takes <paramref name="lengthSize"/> bytes (1, 2 or 3).</summary>
    /// <param name="lengthSize">The size of the length field.</param>
    /// <returns>The position of the length field, to give to <see cref="EndVector"/>.</returns>
    public int BeginVector(int lengthSize)
    {
        var start = Length;
        _buffer.Slice(Length, lengthSize).Clear();
        Length += lengthSize;
        return start;
    }

    /// <summary>Ends a vector: writes its length into the field that <see cref="BeginVector"/> left.</summary>
    /// <param name="start">What <see cref="BeginVector"/> returned.</param>
    /// <param name="lengthSize">The size of the length field, the same as for <see cref="BeginVector"/>.</param>
    public void EndVector(int start, int lengthSize)
    {
        var length = Length - start - lengthSize;
        for (var i = 0; i < lengthSize; i++)
        {
            _buffer[start + i] = (byte)(length >> (8 * (lengthSize - 1 - i)));
        }
    }
}
