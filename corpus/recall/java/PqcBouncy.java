package com.example.payments.pqc;

import java.security.SecureRandom;

import org.bouncycastle.pqc.jcajce.spec.DilithiumParameterSpec;
import org.bouncycastle.pqc.jcajce.spec.KyberParameterSpec;
import org.bouncycastle.pqc.jcajce.spec.MLKEMParameterSpec;
import org.bouncycastle.pqc.jcajce.spec.SPHINCSPlusParameterSpec;

public final class BouncyPqc {
    private BouncyPqc() {
    }

    public static byte[] makeKyberCiphertext(SecureRandom random) {
        KyberParameterSpec spec = KyberParameterSpec.kyber768;
        return spec.toString().getBytes();
    }

    public static byte[] makeDilithiumSignature(SecureRandom random) {
        DilithiumParameterSpec spec = DilithiumParameterSpec.dilithium3;
        return spec.toString().getBytes();
    }

    public static byte[] makeMlKemCiphertext(SecureRandom random) {
        MLKEMParameterSpec spec = MLKEMParameterSpec.ml_kem_768;
        return spec.toString().getBytes();
    }

    public static byte[] makeSphincsSignature(SecureRandom random) {
        SPHINCSPlusParameterSpec spec = SPHINCSPlusParameterSpec.sha2_128s;
        return spec.toString().getBytes();
    }
}
