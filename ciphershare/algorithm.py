"""Names of the encryption engines."""


class Algorithm:
    """Engine names, exactly as they are written into package headers.

    HYBRID is the three-stage CLASSICAL cipher (Caesar, Vigenère, columnar
    transposition). The combined X25519 + ML-KEM mode is a different idea, so
    it is never called "hybrid" in the code or on screen.
    """

    HYBRID = 'HYBRID_V1'
    CAESAR = 'CAESAR_V1'
    VIGENERE = 'VIGENERE_V1'
    AES = 'AES_256_GCM'
    PQ_MLKEM = 'MLKEM768_AES_256_GCM'
    PQ_X25519_MLKEM = 'X25519_MLKEM768_AES_256_GCM'

    CLASSICAL = (HYBRID, CAESAR, VIGENERE)        # text ciphers for teaching
    POST_QUANTUM = (PQ_MLKEM, PQ_X25519_MLKEM)    # public-key packages, version 3
    MODERN = (AES,) + POST_QUANTUM                # binary ciphertext with an AES-GCM tag
    ALL = (HYBRID, AES, CAESAR, VIGENERE) + POST_QUANTUM
