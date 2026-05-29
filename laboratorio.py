import binascii
from Crypto.Cipher import DES, DES3, AES
from Crypto.Random import get_random_bytes
from Crypto.Util.Padding import pad, unpad

def solicitar_datos():
    """Solicita key, IV y texto a cifrar desde la terminal."""
    print("\n=== CIFRADO SIMÉTRICO: DES | 3DES | AES-256 ===\n")
    key_input = input("Ingrese la clave (key)                    : ").encode("utf-8")
    iv_input  = input("Ingrese el vector de inicialización (IV)  : ").encode("utf-8")
    texto     = input("Ingrese el texto a cifrar                 : ").encode("utf-8")
    return key_input, iv_input, texto


def ajustar_bytes(data: bytes, size: int, nombre: str) -> bytes:
    """
    Ajusta 'data' al tamaño exacto 'size':
      - Si es mayor  → trunca.
      - Si es menor  → rellena con bytes aleatorios (get_random_bytes).
      - Si es igual  → lo deja sin cambios.
    """
    if len(data) > size:
        resultado = data[:size]
        print(f"    [{nombre}] Truncado a {size} bytes.")
    elif len(data) < size:
        extra     = get_random_bytes(size - len(data))
        resultado = data + extra
        print(f"    [{nombre}] Rellenado con {size - len(data)} byte(s) aleatorio(s).")
    else:
        resultado = data
        print(f"    [{nombre}] Tamaño correcto ({size} bytes). Sin cambios.")
    return resultado


def preparar_parametros(key_raw, iv_raw, key_size, iv_size, algoritmo):
    """Ajusta y muestra los parámetros finales para un algoritmo dado."""
    print(f"\n  --- Ajuste de parámetros para {algoritmo} ---")
    key = ajustar_bytes(key_raw, key_size, "KEY")
    iv  = ajustar_bytes(iv_raw,  iv_size,  "IV ")
    print(f"    Key final : {binascii.hexlify(key).decode()}")
    print(f"    IV  final : {binascii.hexlify(iv).decode()}")
    return key, iv


def cifrar_des(key_raw, iv_raw, texto):
    """Cifra 'texto' con DES en modo CBC. Clave: 8 bytes. IV: 8 bytes."""
    key, iv = preparar_parametros(key_raw, iv_raw, 8, 8, "DES")
    cipher  = DES.new(key, DES.MODE_CBC, iv)
    ct      = cipher.encrypt(pad(texto, DES.block_size))
    print(f"    [DES] Texto cifrado (hex) : {binascii.hexlify(ct).decode()}")
    return ct, key, iv


def descifrar_des(ct, key, iv):
    """Descifra 'ct' con DES en modo CBC."""
    cipher = DES.new(key, DES.MODE_CBC, iv)
    pt     = unpad(cipher.decrypt(ct), DES.block_size)
    print(f"    [DES] Texto descifrado    : {pt.decode('utf-8')}")
    return pt


def cifrar_3des(key_raw, iv_raw, texto):
    """Cifra 'texto' con 3DES en modo CBC. Clave: 24 bytes. IV: 8 bytes."""
    key, iv = preparar_parametros(key_raw, iv_raw, 24, 8, "3DES")
    # adjust_key_parity corrige la paridad de bits requerida por 3DES
    key     = DES3.adjust_key_parity(key)
    cipher  = DES3.new(key, DES3.MODE_CBC, iv)
    ct      = cipher.encrypt(pad(texto, DES3.block_size))
    print(f"    [3DES] Texto cifrado (hex) : {binascii.hexlify(ct).decode()}")
    return ct, key, iv


def descifrar_3des(ct, key, iv):
    """Descifra 'ct' con 3DES en modo CBC."""
    cipher = DES3.new(key, DES3.MODE_CBC, iv)
    pt     = unpad(cipher.decrypt(ct), DES3.block_size)
    print(f"    [3DES] Texto descifrado    : {pt.decode('utf-8')}")
    return pt


def cifrar_aes256(key_raw, iv_raw, texto):
    """Cifra 'texto' con AES-256 en modo CBC. Clave: 32 bytes. IV: 16 bytes."""
    key, iv = preparar_parametros(key_raw, iv_raw, 32, 16, "AES-256")
    cipher  = AES.new(key, AES.MODE_CBC, iv)
    ct      = cipher.encrypt(pad(texto, AES.block_size))
    print(f"    [AES-256] Texto cifrado (hex) : {binascii.hexlify(ct).decode()}")
    return ct, key, iv


def descifrar_aes256(ct, key, iv):
    """Descifra 'ct' con AES-256 en modo CBC."""
    cipher = AES.new(key, AES.MODE_CBC, iv)
    pt     = unpad(cipher.decrypt(ct), AES.block_size)
    print(f"    [AES-256] Texto descifrado    : {pt.decode('utf-8')}")
    return pt


if __name__ == "__main__":

    key_raw, iv_raw, texto = solicitar_datos()

    # ── DES ──────────────────────────────────────────────────────────────────
    print("\n" + "="*50)
    print("  ALGORITMO: DES")
    print("="*50)
    ct_des, k_des, iv_des = cifrar_des(key_raw, iv_raw, texto)
    descifrar_des(ct_des, k_des, iv_des)

    # ── 3DES ─────────────────────────────────────────────────────────────────
    print("\n" + "="*50)
    print("  ALGORITMO: 3DES")
    print("="*50)
    ct_3des, k_3des, iv_3des = cifrar_3des(key_raw, iv_raw, texto)
    descifrar_3des(ct_3des, k_3des, iv_3des)

    # ── AES-256 ──────────────────────────────────────────────────────────────
    print("\n" + "="*50)
    print("  ALGORITMO: AES-256")
    print("="*50)
    ct_aes, k_aes, iv_aes = cifrar_aes256(key_raw, iv_raw, texto)
    descifrar_aes256(ct_aes, k_aes, iv_aes)

    print("\n" + "="*50)
    print("  Proceso completado exitosamente.")
    print("="*50 + "\n")
