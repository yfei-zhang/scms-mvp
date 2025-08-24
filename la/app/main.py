import base64
import os
from pprint import pprint
from typing import Annotated
from fastapi import Body, FastAPI, File, Form, Request, Response
import sys
from pathlib import Path

import httpx
import redis
from common import utils as app_utils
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

LA_HOST = os.getenv("LA.HOST")
PRA_HOST = os.getenv("PRA.HOST")
PCA_HOST = os.getenv("PCA.HOST")
DB_URL = os.getenv("DB_URL", "sqlite:///./test.db")
LA_ID = os.getenv("LA_ID")
# asn1decoder_path = str(
#     (Path(__file__).parent.parent.parent.parent / "scms-asn1-parser")
# )
# print(f"Adding path: {asn1decoder_path} to sys.path")
# sys.path.append(asn1decoder_path)  # 添加上级目录

from v2xasn1encoder import V2XASN1Encoder
from v2xasn1decoder import V2XASN1Decoder
import utils
cert = None
pracert = None
pcacert = None
pcacertid=None
pracertid=None
decoder = V2XASN1Decoder()
encoder = V2XASN1Encoder()

app = FastAPI(root_path="/v1")
pool = redis.ConnectionPool(host='localhost', port=6379, db=0, decode_responses=True)
r = redis.Redis(connection_pool=pool)
def init():
    
    if PRA_ENC_PUB is None or PRA_ENC_PRI is None or PRA_SIGN_PUB is None or PRA_SIGN_PRI is None or PCA_ENC_PUB is None or PCA_ENC_PRI is None or PCA_SIGN_PUB is None or PCA_SIGN_PRI is None or LA_ENC_PUB is None or LA_ENC_PRI is None or LA_SIGN_PUB is None or LA_SIGN_PRI is None:
        raise ValueError("environment variable must be set and not None.")
    if PRA_HOST is None or LA_HOST is None or PCA_HOST is None:
        raise EnvironmentError("One or more required environment variables (PRA.HOST, LA.HOST, PCA.HOST) are not set.")
    global cert
    global pracert
    global pcacert
    global pcacertid
    global pracertid
    if cert is None:
        ctl = utils.get_ctl(r)
        cert = decoder.decodeCertificateChainSpdu(ctl, certid=LA_HOST)
        pracert = decoder.decodeCertificateChainSpdu(ctl, certid=PRA_HOST)
        pcacert = decoder.decodeCertificateChainSpdu(ctl, certid=PCA_HOST)
        pcacertid=bytes.fromhex(utils.sm3Hash(bytearray(encoder.encodeSPDU("Certificate", pcacert)), 8))
        pracertid=bytes.fromhex(utils.sm3Hash(bytearray(encoder.encodeSPDU("Certificate", pracert)), 8))

@app.post("/lv")
async def linkageValue(
    data: bytes = Body(..., media_type="application/octet-stream")
):
    if LA_ID is None or PRA_ENC_PUB is None or PRA_ENC_PRI is None or PRA_SIGN_PUB is None or PRA_SIGN_PRI is None or PCA_ENC_PUB is None or PCA_ENC_PRI is None or PCA_SIGN_PUB is None or PCA_SIGN_PRI is None or LA_ENC_PUB is None or LA_ENC_PRI is None or LA_SIGN_PUB is None or LA_SIGN_PRI is None:
        raise ValueError("environment variable must be set and not None.")

    decoded = decoder.decodeV2XSecDataEnc(data,bytes.fromhex(LA_ENC_PUB), bytes.fromhex(LA_ENC_PRI))
    tbs = decoder.decodeV2XSecDataSign(decoded)
    # print("---------------la tbs:")
    # pprint(tbs, indent=2)
    
    # pprint(cert, indent=2)
    individualLVRequest = tbs['content'][1][1][1]
    response = encoder.build_la_pra_linkage_value_response_spdu(cert=cert,receiptCert=pracertid, pcaCert=pcacertid,
                                                    laId=LA_ID,
                                                    iMin=individualLVRequest["header"]["iMin"],
                                                        iMax=individualLVRequest["header"]["iMax"],
                                                            jMax=individualLVRequest['jMax'],
                                                                numberOfFreshInd=individualLVRequest['numberOfFreshInd'],
                                                                    continuationsInd=individualLVRequest['continuationsInd'],
                                                                    signpubKey=LA_SIGN_PUB,
                                                                    signPriKey=LA_SIGN_PRI,
                                                                    pcaEncKey=bytes.fromhex(PCA_ENC_PUB),
                                                                    encpubKey=bytes.fromhex(LA_ENC_PUB),
                                                                    encpriKey=bytes.fromhex(LA_ENC_PRI),
                                                                    recipientKey=bytes.fromhex(PRA_ENC_PUB))
    
    
    # decoded2 = decoder.decodeV2XSecDataEnc(response,bytes.fromhex(PRA_ENC_PUB), bytes.fromhex(PRA_ENC_PRI))
    # print("---------------la response decoded:")
    # # pprint(decoded2)
    # new_var = decoder.decodeSPDU("V2XSecData",decoded2)["content"][1]["tbsData"]["payload"]["data"]["content"][1]
    # # pprint(new_var)
    # tbs = decoder.decodeSPDU("ScmsPdu", new_var)
    # print("---------------la response tbs:")
    # pprint(tbs, indent=2)
    return Response(
        content=response,
        media_type="application/octet-stream",
    )
init()        

    



