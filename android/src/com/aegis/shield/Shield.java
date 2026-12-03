package com.aegis.shield;

import java.nio.ByteBuffer;

final class Shield {
    static final int PRIME = 145_027_307;
    static final String LABEL = "145,027,307";

    private Shield() {}

    static byte[] primeBytes() {
        return ByteBuffer.allocate(4).putInt(PRIME).array();
    }
}
