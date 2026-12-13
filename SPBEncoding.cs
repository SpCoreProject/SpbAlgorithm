using System;
using System.IO;
using System.Security.Cryptography;
using System.Text;

namespace SpbAlgorithm
{
    public class SPBEncoding
    {
        internal static readonly byte[] Magic = new byte[] { (byte)'S', (byte)'P', (byte)'B', (byte)'1' };
        internal const byte FormatVersion = 0x01;
        internal const int NonceSize = 16;
        internal const int HeaderSize = 4 + 1 + NonceSize; // 21 bytes
        internal const int TagSize = 32;
        internal const int ChunkSize = 65536; // 64 KB (1024 x 64-byte keystream blocks)

        private static readonly byte[] EncKeyLabel = Encoding.ASCII.GetBytes("SPB-ENC-KEY:");
        private static readonly byte[] MacKeyLabel = Encoding.ASCII.GetBytes("SPB-MAC-KEY:");

        public static string EncodeText(string plainText, string key)
        {
            if (plainText == null)
                throw new ArgumentNullException(nameof(plainText));

            byte[] plainBytes = Encoding.UTF8.GetBytes(plainText);
            byte[] encrypted = EncodeBytes(plainBytes, key);
            return BytesToHex(encrypted);
        }

        public static byte[] EncodeBytes(byte[] plainBytes, string key)
        {
            if (plainBytes == null)
                throw new ArgumentNullException(nameof(plainBytes));
            if (string.IsNullOrEmpty(key))
                throw new ArgumentException("Key cannot be null or empty.", nameof(key));

            byte[] nonce = new byte[NonceSize];
            RandomNumberGenerator.Fill(nonce);

            byte[] header = BuildHeader(nonce);
            byte[] keyBytes = Encoding.UTF8.GetBytes(key);
            byte[] encKey = DeriveSubKey(EncKeyLabel, keyBytes, nonce);
            byte[] macKey = DeriveSubKey(MacKeyLabel, keyBytes, nonce);

            byte[] output = new byte[HeaderSize + plainBytes.Length + TagSize];
            Buffer.BlockCopy(header, 0, output, 0, HeaderSize);

            byte[] macState = InitMac(macKey, header);
            byte[] ksInput = new byte[64 + NonceSize + 8];
            Buffer.BlockCopy(encKey, 0, ksInput, 0, 64);
            Buffer.BlockCopy(nonce, 0, ksInput, 64, NonceSize);

            ulong blockCounter = 0;
            ulong chunkIndex = 0;
            int offset = 0;

            while (offset < plainBytes.Length)
            {
                int chunkLen = Math.Min(ChunkSize, plainBytes.Length - offset);
                int outChunkOffset = HeaderSize + offset;

                TransformChunk(plainBytes, offset, output, outChunkOffset, chunkLen, ksInput, ref blockCounter);
                macState = UpdateMac(macState, macKey, chunkIndex, output, outChunkOffset, chunkLen);

                offset += chunkLen;
                chunkIndex++;
            }

            byte[] tag = FinalizeMac(macState, macKey, (ulong)plainBytes.Length);
            Buffer.BlockCopy(tag, 0, output, HeaderSize + plainBytes.Length, TagSize);
            return output;
        }

        public static void EncodeFile(string inputFilePath, string outputFilePath, string key)
        {
            if (string.IsNullOrWhiteSpace(inputFilePath))
                throw new ArgumentException("Input file path cannot be empty.", nameof(inputFilePath));
            if (string.IsNullOrWhiteSpace(outputFilePath))
                throw new ArgumentException("Output file path cannot be empty.", nameof(outputFilePath));
            if (string.IsNullOrEmpty(key))
                throw new ArgumentException("Key cannot be null or empty.", nameof(key));
            if (!File.Exists(inputFilePath))
                throw new FileNotFoundException("Input file not found.", inputFilePath);
            if (string.Equals(Path.GetFullPath(inputFilePath), Path.GetFullPath(outputFilePath), StringComparison.OrdinalIgnoreCase))
                throw new ArgumentException("Input and output file paths must be different.");

            byte[] nonce = new byte[NonceSize];
            RandomNumberGenerator.Fill(nonce);

            byte[] header = BuildHeader(nonce);
            byte[] keyBytes = Encoding.UTF8.GetBytes(key);
            byte[] encKey = DeriveSubKey(EncKeyLabel, keyBytes, nonce);
            byte[] macKey = DeriveSubKey(MacKeyLabel, keyBytes, nonce);

            byte[] macState = InitMac(macKey, header);
            byte[] ksInput = new byte[64 + NonceSize + 8];
            Buffer.BlockCopy(encKey, 0, ksInput, 0, 64);
            Buffer.BlockCopy(nonce, 0, ksInput, 64, NonceSize);

            byte[] inBuffer = new byte[ChunkSize];
            byte[] outBuffer = new byte[ChunkSize];
            ulong blockCounter = 0;
            ulong chunkIndex = 0;
            ulong totalPlainLength = 0;

            using (FileStream input = new FileStream(inputFilePath, FileMode.Open, FileAccess.Read, FileShare.Read))
            using (FileStream output = new FileStream(outputFilePath, FileMode.Create, FileAccess.Write, FileShare.None))
            {
                output.Write(header, 0, HeaderSize);

                while (true)
                {
                    int read = ReadExact(input, inBuffer, ChunkSize);
                    if (read == 0)
                        break;

                    TransformChunk(inBuffer, 0, outBuffer, 0, read, ksInput, ref blockCounter);
                    output.Write(outBuffer, 0, read);
                    macState = UpdateMac(macState, macKey, chunkIndex, outBuffer, 0, read);

                    totalPlainLength += (ulong)read;
                    chunkIndex++;
                }

                byte[] tag = FinalizeMac(macState, macKey, totalPlainLength);
                output.Write(tag, 0, TagSize);
            }
        }

        internal static byte[] BuildHeader(byte[] nonce)
        {
            byte[] header = new byte[HeaderSize];
            Buffer.BlockCopy(Magic, 0, header, 0, 4);
            header[4] = FormatVersion;
            Buffer.BlockCopy(nonce, 0, header, 5, NonceSize);
            return header;
        }

        internal static byte[] DeriveSubKey(byte[] label, byte[] keyBytes, byte[] nonce)
        {
            byte[] buf = new byte[label.Length + keyBytes.Length + nonce.Length];
            Buffer.BlockCopy(label, 0, buf, 0, label.Length);
            Buffer.BlockCopy(keyBytes, 0, buf, label.Length, keyBytes.Length);
            Buffer.BlockCopy(nonce, 0, buf, label.Length + keyBytes.Length, nonce.Length);
            return SPB512.HashBytes(buf);
        }

        internal static byte[] DeriveEncKey(byte[] keyBytes, byte[] nonce)
        {
            return DeriveSubKey(EncKeyLabel, keyBytes, nonce);
        }

        internal static byte[] DeriveMacKey(byte[] keyBytes, byte[] nonce)
        {
            return DeriveSubKey(MacKeyLabel, keyBytes, nonce);
        }

        internal static byte[] InitMac(byte[] macKey, byte[] header)
        {
            byte[] buf = new byte[64 + HeaderSize];
            Buffer.BlockCopy(macKey, 0, buf, 0, 64);
            Buffer.BlockCopy(header, 0, buf, 64, HeaderSize);
            return SPB512.HashBytes(buf);
        }

        internal static byte[] UpdateMac(byte[] macState, byte[] macKey, ulong chunkIndex, byte[] cipherBuffer, int offset, int count)
        {
            byte[] buf = new byte[64 + 64 + 8 + count];
            Buffer.BlockCopy(macState, 0, buf, 0, 64);
            Buffer.BlockCopy(macKey, 0, buf, 64, 64);
            WriteBigEndian64(buf, 128, chunkIndex);
            Buffer.BlockCopy(cipherBuffer, offset, buf, 136, count);
            return SPB512.HashBytes(buf);
        }

        internal static byte[] FinalizeMac(byte[] macState, byte[] macKey, ulong totalCipherLength)
        {
            byte[] buf = new byte[64 + 64 + 8];
            Buffer.BlockCopy(macState, 0, buf, 0, 64);
            Buffer.BlockCopy(macKey, 0, buf, 64, 64);
            WriteBigEndian64(buf, 128, totalCipherLength);
            byte[] full = SPB512.HashBytes(buf);
            byte[] tag = new byte[TagSize];
            Buffer.BlockCopy(full, 0, tag, 0, TagSize);
            return tag;
        }

        internal static void TransformChunk(byte[] src, int srcOffset, byte[] dst, int dstOffset, int length, byte[] ksInput, ref ulong blockCounter)
        {
            int pos = 0;
            while (pos < length)
            {
                WriteBigEndian64(ksInput, 64 + NonceSize, blockCounter);
                byte[] keystream = SPB512.HashBytes(ksInput);
                blockCounter++;

                int take = Math.Min(64, length - pos);
                for (int i = 0; i < take; i++)
                {
                    dst[dstOffset + pos + i] = (byte)(src[srcOffset + pos + i] ^ keystream[i]);
                }
                pos += take;
            }
        }

        internal static void WriteBigEndian64(byte[] buffer, int offset, ulong value)
        {
            for (int i = 0; i < 8; i++)
            {
                buffer[offset + i] = (byte)(value >> (56 - i * 8));
            }
        }

        internal static int ReadExact(Stream stream, byte[] buffer, int count)
        {
            int total = 0;
            while (total < count)
            {
                int n = stream.Read(buffer, total, count - total);
                if (n == 0)
                    break;
                total += n;
            }
            return total;
        }

        internal static string BytesToHex(byte[] bytes)
        {
            const string hexChars = "0123456789ABCDEF";
            char[] chars = new char[bytes.Length * 2];
            for (int i = 0; i < bytes.Length; i++)
            {
                chars[i * 2] = hexChars[bytes[i] >> 4];
                chars[i * 2 + 1] = hexChars[bytes[i] & 0x0F];
            }
            return new string(chars);
        }
    }
}
