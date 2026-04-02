
import os
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from PIL import Image
import io


def create_test_image(width=320, height=320):
   
    img = Image.new("RGB", (width, height), "white")
    pixels = img.load()

    for y in range(height):
        for x in range(width):
            # create distinct coloured regions
            if x < width // 3:
                if y < height // 2:
                    pixels[x, y] = (220, 50, 50)   # red block
                else:
                    pixels[x, y] = (50, 50, 220)   # blue block
            elif x < 2 * width // 3:
                if (y // 20) % 2 == 0:
                    pixels[x, y] = (50, 200, 50)   # green stripes
                else:
                    pixels[x, y] = (255, 255, 255)  # white stripes
            else:
                # gradient section
                shade = int((y / height) * 255)
                pixels[x, y] = (shade, shade, 0)

    return img


def image_to_raw_bytes(img):
   
    return img.tobytes()


def raw_bytes_to_image(raw_bytes, width, height):
   
    expected = width * height * 3
    raw_bytes = raw_bytes[:expected]
    return Image.frombytes("RGB", (width, height), raw_bytes)


def pad_to_block_size(data, block_size=16):
    padding_len = block_size - (len(data) % block_size)
    return data + bytes([padding_len] * padding_len)


def encrypt_ecb(key, plaintext_bytes):
   
    padded = pad_to_block_size(plaintext_bytes)
    cipher = Cipher(algorithms.AES(key), modes.ECB())
    encryptor = cipher.encryptor()
    return encryptor.update(padded) + encryptor.finalize()


def encrypt_cbc(key, iv, plaintext_bytes):
    
    padded = pad_to_block_size(plaintext_bytes)
    cipher = Cipher(algorithms.AES(key), modes.CBC(iv))
    encryptor = cipher.encryptor()
    return encryptor.update(padded) + encryptor.finalize()


def run_ecb_penguin_demo(output_dir=None):
   
    if output_dir is None:
        output_dir = os.path.join(os.path.dirname(os.path.dirname(__file__)), "images")
    os.makedirs(output_dir, exist_ok=True)

    width, height = 320, 320
    key = os.urandom(16)  # AES-128 key
    iv = os.urandom(16)   # IV for CBC mode

    # create and save original
    original = create_test_image(width, height)
    original_path = os.path.join(output_dir, "ecb_original.png")
    original.save(original_path)

    # get raw pixel data
    raw_pixels = image_to_raw_bytes(original)

    # ECB encryption — patterns should still be visible
    ecb_encrypted = encrypt_ecb(key, raw_pixels)
    ecb_img = raw_bytes_to_image(ecb_encrypted, width, height)
    ecb_path = os.path.join(output_dir, "ecb_encrypted.png")
    ecb_img.save(ecb_path)

    # CBC encryption — should look like random noise
    cbc_encrypted = encrypt_cbc(key, iv, raw_pixels)
    cbc_img = raw_bytes_to_image(cbc_encrypted, width, height)
    cbc_path = os.path.join(output_dir, "cbc_encrypted.png")
    cbc_img.save(cbc_path)

    return {
        "original": original_path,
        "ecb": ecb_path,
        "cbc": cbc_path,
        "original_img": original,
        "ecb_img": ecb_img,
        "cbc_img": cbc_img,
    }


if __name__ == "__main__":
    print("Running ECB Penguin Demo...")
    results = run_ecb_penguin_demo()
    print(f"Original:      {results['original']}")
    print(f"ECB encrypted: {results['ecb']}")
    print(f"CBC encrypted: {results['cbc']}")
    print("\nCompare the images — notice how ECB preserves the block structure")
    print("while CBC produces what looks like random noise.")
