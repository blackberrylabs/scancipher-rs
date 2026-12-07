using System;
using System.Security.Cryptography;

namespace Payments.Session;

public static class Tokens
{
    private const string Alphabet = "abcdefghijklmnopqrstuvwxyz0123456789";
    private static readonly Random WeakRandom = new Random();

    public static string MakeResetToken()
    {
        var builder = new char[32];
        for (var i = 0; i < builder.Length; i++)
        {
            builder[i] = Alphabet[WeakRandom.Next(Alphabet.Length)];
        }
        return new string(builder);
    }

    public static int MakeJitterMs()
    {
        int jitter = (int)(new Random().NextDouble() * 500);
        return jitter;
    }

    public static string MakeSalt()
    {
        var salt = RandomNumberGenerator.GetBytes(16);
        return Convert.ToHexString(salt);
    }

    public static string MakeRequestId()
    {
        return Guid.NewGuid().ToString();
    }
}
