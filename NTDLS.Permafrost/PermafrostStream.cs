using System;
using System.IO;

namespace NTDLS.Permafrost
{
    /// <summary>
    /// Stream implementation of the NASCCL/Permafrost (NetworkDLS Algorithmic Symmetric Cipher Cryptography Library).
    /// </summary>
    public class PermafrostStream : Stream, IDisposable
    {
        private readonly PermafrostCipher _permafrost;

        private readonly Stream? _innerStream = null;
        private readonly bool _leaveOpen;
        private bool _disposed;

        /// <summary>
        /// Whether the stream can be read.
        /// </summary>
        public override bool CanRead => _innerStream?.CanRead == true;

        /// <summary>
        /// Whether the stream can be written.
        /// </summary>
        public override bool CanWrite => _innerStream?.CanWrite == true;

        /// <summary>
        /// Whether a seek can be performed on the stream. This is not supported.
        /// </summary>
        public override bool CanSeek => false;

        /// <summary>
        /// The length of the stream. This is not supported.
        /// </summary>
        public override long Length => throw new NotSupportedException();

        /// <summary>
        /// The position of the stream. This is not supported.
        /// </summary>
        public override long Position
        {
            get => throw new NotSupportedException();
            set => throw new NotSupportedException();
        }

        #region Constructors.

        /// <summary>
        /// Initializes a new instance of the Permafrost stream using a string key.
        /// </summary>
        /// <param name="innerStream">Stream from outside operation.</param>
        /// <param name="key">The UTF8 string to use as the encryption/decryption key.</param>
        /// <param name="mode">Whether to use AutoReset mode or Continuous mode. In AutoReset mode the order of encryption and decryption do not matter, but in Continuous mode, the encryption is expected to be continuous and each call to Cipher() depends on the call before it.</param>
        /// <param name="seed">Byte array used to generate key schedules. Uses a built-in default when null.</param>
        /// <param name="keyScheduleCount">The number of key schedules to generate. Uses <see cref="PermafrostCipher.DefaultKeyScheduleCount"/> when 0.</param>
        /// <param name="leaveOpen">Whether the inner stream should be left open on dispose.</param>
        public PermafrostStream(Stream innerStream, string key, PermafrostMode mode = PermafrostMode.Continuous,
            byte[]? seed = null, int keyScheduleCount = PermafrostCipher.DefaultKeyScheduleCount, bool leaveOpen = false)
        {
            _innerStream = innerStream ?? throw new ArgumentNullException(nameof(innerStream));
            _leaveOpen = leaveOpen;
            _permafrost = new PermafrostCipher(key, mode, seed, keyScheduleCount);
        }

        /// <summary>
        /// Initializes a new instance of the Permafrost stream using a byte array key.
        /// </summary>
        /// <param name="innerStream">Stream from outside operation.</param>
        /// <param name="key">The bytes to use as the encryption/decryption key.</param>
        /// <param name="mode">Whether to use AutoReset mode or Continuous mode. In AutoReset mode the order of encryption and decryption do not matter, but in Continuous mode, the encryption is expected to be continuous and each call to Cipher() depends on the call before it.</param>
        /// <param name="seed">Byte array used to generate key schedules. Uses a built-in default when null.</param>
        /// <param name="keyScheduleCount">The number of key schedules to generate. Uses <see cref="PermafrostCipher.DefaultKeyScheduleCount"/> when 0.</param>
        /// <param name="leaveOpen">Whether the inner stream should be left open on dispose.</param>
        public PermafrostStream(Stream innerStream, byte[] key, PermafrostMode mode = PermafrostMode.Continuous,
            byte[]? seed = null, int keyScheduleCount = PermafrostCipher.DefaultKeyScheduleCount, bool leaveOpen = false)
        {
            _innerStream = innerStream ?? throw new ArgumentNullException(nameof(innerStream));
            _leaveOpen = leaveOpen;
            _permafrost = new PermafrostCipher(key, mode, seed, keyScheduleCount);
        }

        #endregion

        /// <summary>
        /// Flushes the stream.
        /// </summary>
        public override void Flush()
            => _innerStream?.Flush();

        /// <summary>
        /// Size of the scratch buffer used when writing. It only ever holds ciphertext.
        /// </summary>
        private const int WriteBufferSize = 80 * 1024;

        /// <summary>
        /// Reads from the stream and encrypts/decrypts the bytes.
        /// </summary>
        public override int Read(byte[] buffer, int offset, int count)
            => Read(buffer.AsSpan(offset, count));

        /// <summary>
        /// Reads from the stream and encrypts/decrypts the bytes in place in the caller's buffer,
        /// so no intermediate copy of the decrypted data is ever made.
        /// </summary>
        /// <remarks>
        /// Overridden so the base <see cref="Stream"/> implementation (which copies through a shared,
        /// uncleared ArrayPool buffer) is never used.
        /// </remarks>
        public override int Read(Span<byte> buffer)
        {
            if (_disposed)
            {
                throw new ObjectDisposedException(nameof(Permafrost));
            }
            if (_innerStream == null)
            {
                throw new InvalidOperationException("Stream is not readable.");
            }

            int bytesRead = _innerStream.Read(buffer);
            _permafrost.Cipher(buffer[..bytesRead], buffer[..bytesRead]);
            return bytesRead;
        }

        /// <summary>
        /// Encrypts or decrypts the bytes and writes to the stream.
        /// </summary>
        public override void Write(byte[] buffer, int offset, int count)
            => Write(buffer.AsSpan(offset, count));

        /// <summary>
        /// Encrypts or decrypts the bytes and writes to the stream. The caller's data is ciphered directly into
        /// a scratch buffer, so the scratch buffer only ever contains output (never a copy of the input).
        /// </summary>
        /// <remarks>
        /// Overridden so the base <see cref="Stream"/> implementation (which copies through a shared,
        /// uncleared ArrayPool buffer) is never used.
        /// </remarks>
        public override void Write(ReadOnlySpan<byte> buffer)
        {
            if (_disposed)
            {
                throw new ObjectDisposedException(nameof(Permafrost));
            }
            if (_innerStream == null)
            {
                throw new InvalidOperationException("Stream is not writable.");
            }

            byte[] output = new byte[Math.Min(buffer.Length, WriteBufferSize)];

            while (!buffer.IsEmpty)
            {
                int length = Math.Min(buffer.Length, output.Length);
                _permafrost.Cipher(buffer[..length], output);
                _innerStream.Write(output, 0, length);
                buffer = buffer[length..];
            }
        }

        /// <summary>
        /// Unsupported stream seek operation.
        /// </summary>
        public override long Seek(long offset, SeekOrigin origin)
            => throw new NotSupportedException();

        /// <summary>
        /// Unsupported stream set length operation.
        /// </summary>
        /// <param name="value"></param>
        /// <exception cref="NotSupportedException"></exception>
        public override void SetLength(long value)
            => throw new NotSupportedException();

        /// <summary>
        /// Clears out the variables used for encryption.
        /// </summary>
        protected override void Dispose(bool disposing)
        {
            if (!_disposed)
            {
                if (disposing)
                {
                    if (!_leaveOpen && _innerStream != null)
                    {
                        _innerStream.Dispose();
                    }
                }

                _permafrost.Destroy();
                _disposed = true;
            }

            base.Dispose(disposing);
        }
    }
}
