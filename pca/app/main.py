import base64
import os
from pprint import pprint
from typing import Annotated
from fastapi import Body, FastAPI, File, Form, Request, Response
from pathlib import Path
import httpx
import redis
from common import utils as app_utils
import utils
app_utils.loadEnv()
PRA_SIGN_PRI = os.getenv("PRA.SIGN_PRI")
PRA_SIGN_PUB = os.getenv("PRA.SIGN_PUB")
PRA_ENC_PRI = os.getenv("PRA.ENC_PRI")
PRA_ENC_PUB = os.getenv("PRA.ENC_PUB")
PCA_SIGN_PRI = os.getenv("PCA.SIGN_PRI")
PCA_SIGN_PUB = os.getenv("PCA.SIGN_PUB")
PCA_ENC_PRI = os.getenv("PCA.ENC_PRI")
PCA_ENC_PUB = os.getenv("PCA.ENC_PUB")
LA_SIGN_PRI = os.getenv("LA.SIGN_PRI")
LA_SIGN_PUB = os.getenv("LA.SIGN_PUB")
LA_ENC_PRI = os.getenv("LA.ENC_PRI")
LA_ENC_PUB = os.getenv("LA.ENC_PUB")
PCA_SIGN_PRI_BIN = bytes.fromhex(PCA_SIGN_PRI) if PCA_SIGN_PRI else None
PCA_SIGN_PUB_BIN = bytes.fromhex(PCA_SIGN_PUB) if PCA_SIGN_PUB else None
PCA_ENC_PRI_BIN = bytes.fromhex(PCA_ENC_PRI) if PCA_ENC_PRI else None

LA_HOST = os.getenv("LA.HOST")
PRA_HOST = os.getenv("PRA.HOST")
PCA_HOST = os.getenv("PCA.HOST")
if not PCA_ENC_PUB:
    raise EnvironmentError("PCA_ENC_PUB is None")

#     (Path(__file__).parent.parent.parent.parent / "scms-asn1-parser")
# )



# Ensure the current directory is in sys.path for local imports
# current_dir = str(Path(__file__).parent)
# if current_dir not in sys.path:
#     sys.path.append(current_dir)

from v2xasn1encoder import V2XASN1Encoder
from v2xasn1decoder import V2XASN1Decoder

decoder = V2XASN1Decoder()
encoder = V2XASN1Encoder()
app = FastAPI(root_path="/v1")
pool = redis.ConnectionPool(host='localhost', port=6379, db=0, decode_responses=True)
r = redis.Redis(connection_pool=pool)
pracert=None
pcacert=None
pcaid=None
praid=None

def init():
    
    if PRA_ENC_PUB is None or PRA_ENC_PRI is None or PRA_SIGN_PUB is None or PRA_SIGN_PRI is None or PCA_ENC_PUB is None or PCA_ENC_PRI is None or PCA_SIGN_PUB is None or PCA_SIGN_PRI is None or LA_ENC_PUB is None or LA_ENC_PRI is None or LA_SIGN_PUB is None or LA_SIGN_PRI is None or PCA_SIGN_PRI_BIN is None:
        raise ValueError("environment variable must be set and not None.")
    if PRA_HOST is None or LA_HOST is None or PCA_HOST is None:
        raise EnvironmentError("One or more required environment variables (PRA.HOST, LA.HOST, PCA.HOST) are not set.")
    global cert
    global pracert
    global pcacert
    global pcaid
    global praid
    ctl = utils.get_ctl(r)
    pracert = decoder.decodeCertificateChainSpdu(ctl, certid=PRA_HOST)
    pcacert = decoder.decodeCertificateChainSpdu(ctl, certid=PCA_HOST)
    praid=bytes.fromhex(utils.sm3Hash(bytearray(encoder.encodeSPDU("Certificate", pracert))))
    pcaid=bytes.fromhex(utils.sm3Hash(bytearray(encoder.encodeSPDU("Certificate", pcacert))))

@app.post("/raAcaCertRequest")
def request_cert_generation(data: bytes = Body(..., media_type="application/octet-stream")) -> Response:

    if pcaid is None or PCA_ENC_PUB is None or PCA_ENC_PRI is None or PCA_SIGN_PUB is None or PCA_SIGN_PRI is None or PCA_SIGN_PRI_BIN is None or PCA_SIGN_PUB_BIN is None or PCA_ENC_PRI_BIN is None:
        return Response(status_code=500, content=b"PCA environment variable must be set and not None.")
    v2xsecdata = decoder.decodeSPDU("RaAcaCertRequestSpdu",data)
    # pprint(v2xsecdata)
    SignedCertificateRequest = decoder.decodeSPDU("SignedCertificateRequest",v2xsecdata["content"][1])
    
    raAcaCertRequest = SignedCertificateRequest["tbsRequest"]["content"][1][1]
    pbk = raAcaCertRequest['certEncKey']
    pbkid = bytes.fromhex(utils.sm3Hash(bytearray(encoder.encodeSPDU("PublicEncryptionKey", pbk)), 8))
    certEncKey = utils.decompress_public_key(utils.getCompressedKeyWithPrefix(pbk['publicKey'][1]))
    linkageInfo = raAcaCertRequest['linkageInfo']
    tbsCert = raAcaCertRequest['tbsCert']
    iweek = tbsCert['id'][1]['iCert']
    B = utils.decompress_public_key(utils.getCompressedKeyWithPrefix(tbsCert['verifyKeyIndicator'][1][1]))
    # Q = utils.decompress_public_key(tbsCert['encryptionKey']['publicKey'][1])
    reqhash = bytes.fromhex(utils.sm3Hash(bytearray(data),8))
    eecodeRaEeCertAckSpdu = encoder.build_aca_ra_cert_response_spdu(tbscert=tbsCert, 
                                                                    issuerId=pcaid,
                                                                    recipientcertId=pbkid,
                                                                    reqHash=reqhash,
                                                                    B_ij=(B[:32],B[32:]),
                                                                    caid=tbsCert['id'],
                                                                    lv=linkageInfo,
                                                                    signCert = pcacert,
                                                                    signCertId = pcaid,
                                                                    signPriv = PCA_SIGN_PRI_BIN,
                                                                    certEncKey=certEncKey,
                                                                    encPri= PCA_ENC_PRI_BIN)
    return Response(content=eecodeRaEeCertAckSpdu, media_type="application/octet-stream")

# @app.get("/enckey")
# async def getEncKey()-> Response:
#     if PCA_ENC_PUB is None:
#         return Response(status_code=500, content=b"PCA_ENC_PUB is not set")
#     return Response(content=bytes.fromhex(PCA_ENC_PUB), media_type="application/octet-stream")
 

init()


