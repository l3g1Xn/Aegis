package com.aegis.shield;

import java.nio.ByteBuffer;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.util.Arrays;
import javax.crypto.Cipher;
import javax.crypto.Mac;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.SecretKeySpec;
import org.bouncycastle.crypto.AsymmetricCipherKeyPair;
import org.bouncycastle.crypto.SecretWithEncapsulation;
import org.bouncycastle.pqc.crypto.mlkem.MLKEMExtractor;
import org.bouncycastle.pqc.crypto.mlkem.MLKEMGenerator;
import org.bouncycastle.pqc.crypto.mlkem.MLKEMKeyGenerationParameters;
import org.bouncycastle.pqc.crypto.mlkem.MLKEMKeyPairGenerator;
import org.bouncycastle.pqc.crypto.mlkem.MLKEMParameters;
import org.bouncycastle.pqc.crypto.mlkem.MLKEMPrivateKeyParameters;
import org.bouncycastle.pqc.crypto.mlkem.MLKEMPublicKeyParameters;

final class SessionSelfTest {
    private SessionSelfTest() {}

    static String run() throws Exception {
        long started = System.nanoTime();
        SecureRandom random = new SecureRandom();
        MLKEMKeyPairGenerator generator = new MLKEMKeyPairGenerator();
        generator.init(new MLKEMKeyGenerationParameters(random, MLKEMParameters.ml_kem_1024));
        AsymmetricCipherKeyPair pair = generator.generateKeyPair();

        MLKEMGenerator kem = new MLKEMGenerator(random);
        SecretWithEncapsulation enc = kem.generateEncapsulated((MLKEMPublicKeyParameters) pair.getPublic());
        byte[] shared = enc.getSecret();
        byte[] cipherText = enc.getEncapsulation();
        byte[] opened = new MLKEMExtractor((MLKEMPrivateKeyParameters) pair.getPrivate()).extractSecret(cipherText);
        if (!MessageDigest.isEqual(shared, opened)) {
            throw new IllegalStateException("ML-KEM-1024 shared secrets did not match.");
        }

        byte[] key = hkdf(shared, Shield.primeBytes(), utf8("aegis-shield-v1|traffic"));
        byte[] plain = utf8("aegis self-test");
        byte[] sealed = aesGcm(Cipher.ENCRYPT_MODE, key, plain);
        byte[] round = aesGcm(Cipher.DECRYPT_MODE, key, sealed);
        if (!Arrays.equals(plain, round)) {
            throw new IllegalStateException("AES-256-GCM round trip did not match.");
        }
        byte[] tampered = sealed.clone();
        tampered[0] ^= 0x01;
        boolean rejected = false;
        try {
            aesGcm(Cipher.DECRYPT_MODE, key, tampered);
        } catch (Exception rejectedByTag) {
            rejected = true;
        }
        if (!rejected) {
            throw new IllegalStateException("A flipped ciphertext byte was accepted.");
        }
        Arrays.fill(shared, (byte) 0);
        Arrays.fill(opened, (byte) 0);
        Arrays.fill(key, (byte) 0);
        long ms = (System.nanoTime() - started) / 1_000_000L;
        return "ML-KEM-1024 encapsulation is " + cipherText.length + " bytes. AES-256-GCM accepted the round trip and rejected a flipped byte. Shield " + Shield.LABEL + " was mixed into HKDF. " + ms + " ms.";
    }

    private static byte[] hkdf(byte[] ikm, byte[] salt, byte[] info) throws Exception {
        Mac mac = Mac.getInstance("HmacSHA384");
        mac.init(new SecretKeySpec(salt, "HmacSHA384"));
        byte[] prk = mac.doFinal(ikm);
        mac.init(new SecretKeySpec(prk, "HmacSHA384"));
        mac.update(info);
        mac.update((byte) 1);
        byte[] okm = mac.doFinal();
        Arrays.fill(prk, (byte) 0);
        return Arrays.copyOf(okm, 32);
    }

    private static byte[] aesGcm(int mode, byte[] key, byte[] input) throws Exception {
        Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
        byte[] nonce = new byte[12];
        ByteBuffer.wrap(nonce).putInt(8, Shield.PRIME);
        cipher.init(mode, new SecretKeySpec(key, "AES"), new GCMParameterSpec(128, nonce));
        cipher.updateAAD(Shield.primeBytes());
        return cipher.doFinal(input);
    }

    private static byte[] utf8(String value) {
        return value.getBytes(java.nio.charset.StandardCharsets.UTF_8);
    }
}
