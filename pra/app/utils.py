from datetime import datetime, timezone
from gmssl import sm2, sm3, func
from dotenv import load_dotenv
import os

load_dotenv()
SIGN_PRI = os.getenv("SIGN_PRI_HEX")
SIGN_PUB = os.getenv("SIGN_PUB_HEX")
def generateTimeStamp():
    epoch_start = datetime(2004, 1, 1, 0, 0, 0, tzinfo=timezone.utc)
    epoch_end = datetime.now(timezone.utc)
    utc_seconds_duration = int((epoch_end - epoch_start).total_seconds())+5
    return utc_seconds_duration

def generateNextDlTime():
    
    return generateTimeStamp() + 7*24*3600

def sm3Hash(payload) -> str:
    hash_hex = sm3.sm3_hash(payload)[-16:]
    return hash_hex


def sm2Sign(data: bytes) -> str:
    """
    Generate a SM2 signature for the given data.
    """

    sm2_crypt = sm2.CryptSM2(private_key=SIGN_PRI, public_key=SIGN_PUB)
    random_hex_str = func.random_hex(sm2_crypt.para_len)  # 生成随机数 k
    signature = sm2_crypt.sign(data, random_hex_str)  # 签名

    # 解析签名为 r 和 s
    r = signature[:64]  # 前 64 个字符为 r
    s = signature[64:]  # 后 64 个字符为 s

    # print(f"r (rsig): {r}")
    # print(f"s (ssig): {s}")
    return r, s
