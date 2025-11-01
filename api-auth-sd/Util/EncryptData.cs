
using System.Security.Cryptography;
using System.Text;

namespace api_auth_sd.Util
{
    public static class EncryptData
    {
        public static string Encrypt(string data, string secret)
        {
            byte[] iv = new byte[16];
            byte[] array;

            using (Aes aes = Aes.Create())
            {
                aes.Key = Encoding.UTF8.GetBytes(secret);
                aes.IV = iv;

                ICryptoTransform encryptor = aes.CreateEncryptor(aes.Key, aes.IV);
                
                using MemoryStream memoryStream = new();
                using CryptoStream cryptoStream = new(memoryStream, encryptor, CryptoStreamMode.Write);
                using(StreamWriter streamWriter = new(cryptoStream))
                {
                    streamWriter.Write(data);
                }

                array = memoryStream.ToArray();
            }

            return Convert.ToBase64String(array);
        }
    }
}
