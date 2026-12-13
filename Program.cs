using System;
using System.Runtime.CompilerServices;
using System.Text;

namespace SpbAlgorithm
{
    internal class Program
    {
        static string TrimPathQuotes(string path)
        {
            if (string.IsNullOrWhiteSpace(path))
                return string.Empty;
            string p = path.Trim();
            if (p.Length >= 2 && p[0] == '"' && p[p.Length - 1] == '"')
                p = p.Substring(1, p.Length - 2);
            return p;
        }

        static void Main(string[] args)
        {
            try
            {
                Console.OutputEncoding = Encoding.UTF8;
            }
            catch { }

            bool runApp = true;
            while (runApp)
            {
                Console.WriteLine("Please Enter Mode Number");
                Console.WriteLine("Number : 1  >>  Hash 128");
                Console.WriteLine("Number : 2  >>  Hash 192");
                Console.WriteLine("Number : 3  >>  Hash 256");
                Console.WriteLine("Number : 4  >>  Hash 288");
                Console.WriteLine("Number : 5  >>  Hash 384");
                Console.WriteLine("Number : 6  >>  Hash 512");
                Console.WriteLine("Number : 7  >>  Encode Text (Encrypt)");
                Console.WriteLine("Number : 8  >>  Decode Text (Decrypt)");
                Console.WriteLine("Number : 10 >>  Encode File (Encrypt)");
                Console.WriteLine("Number : 11 >>  Decode File (Decrypt)");
                Console.WriteLine("Number : 9  >>  Exit");
                string HashMode = Console.ReadLine();
                if (HashMode == null || HashMode == "9")
                {
                    runApp = false;
                    break;
                }

                try
                {
                    switch (HashMode)
                    {
                        case "1":
                        case "2":
                        case "3":
                        case "4":
                        case "5":
                        case "6":
                            Console.WriteLine("Please Enter Word: ");
                            string Words = Console.ReadLine() ?? string.Empty;
                            switch (HashMode)
                            {
                                case "1": Console.WriteLine(SPB128.Hash(Words)); break;
                                case "2": Console.WriteLine(SPB192.Hash(Words)); break;
                                case "3": Console.WriteLine(SPB256.Hash(Words)); break;
                                case "4": Console.WriteLine(SPB288.Hash(Words)); break;
                                case "5": Console.WriteLine(SPB384.Hash(Words)); break;
                                case "6": Console.WriteLine(SPB512.Hash(Words)); break;
                            }
                            break;
                        case "7":
                            Console.WriteLine("Please Enter Text to Encode: ");
                            string plainText = Console.ReadLine() ?? string.Empty;
                            Console.WriteLine("Please Enter Key: ");
                            string encKey = Console.ReadLine() ?? string.Empty;
                            Console.WriteLine(SPBEncoding.EncodeText(plainText, encKey));
                            break;
                        case "8":
                            Console.WriteLine("Please Enter Encoded Hex: ");
                            string encodedHex = Console.ReadLine() ?? string.Empty;
                            Console.WriteLine("Please Enter Key: ");
                            string decKey = Console.ReadLine() ?? string.Empty;
                            Console.WriteLine(SPBDecoding.DecodeText(encodedHex, decKey));
                            break;
                        case "10":
                            Console.WriteLine("Please Enter Input File Path: ");
                            string encInPath = TrimPathQuotes(Console.ReadLine());
                            Console.WriteLine("Please Enter Output Encrypted File Path: ");
                            string encOutPath = TrimPathQuotes(Console.ReadLine());
                            Console.WriteLine("Please Enter Key: ");
                            string fileEncKey = Console.ReadLine() ?? string.Empty;
                            SPBEncoding.EncodeFile(encInPath, encOutPath, fileEncKey);
                            Console.WriteLine("File encoded successfully.");
                            break;
                        case "11":
                            Console.WriteLine("Please Enter Encrypted File Path: ");
                            string decInPath = TrimPathQuotes(Console.ReadLine());
                            Console.WriteLine("Please Enter Output Decoded File Path: ");
                            string decOutPath = TrimPathQuotes(Console.ReadLine());
                            Console.WriteLine("Please Enter Key: ");
                            string fileDecKey = Console.ReadLine() ?? string.Empty;
                            SPBDecoding.DecodeFile(decInPath, decOutPath, fileDecKey);
                            Console.WriteLine("File decoded successfully.");
                            break;
                        default:
                            Console.WriteLine("The input is invalid !!! ");
                            Console.WriteLine("Please Try Again \r\n");
                            break;
                    }
                }
                catch (Exception ex)
                {
                    Console.WriteLine("Error: " + ex.Message);
                }
            }
        }
    }
}
