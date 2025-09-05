import os
import pprint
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
if PRA_ENC_PUB is None or PRA_ENC_PRI is None or PRA_SIGN_PUB is None or PRA_SIGN_PRI is None or PCA_ENC_PUB is None or PCA_ENC_PRI is None or PCA_SIGN_PUB is None or PCA_SIGN_PRI is None or LA_ENC_PUB is None or LA_ENC_PRI is None or LA_SIGN_PUB is None or LA_SIGN_PRI is None:
        raise ValueError("environment variable must be set and not None.")
pca_enc_pub_bytes = bytes.fromhex(PCA_ENC_PUB)
la_enc_pub_bytes = bytes.fromhex(LA_ENC_PUB)
la_enc_pri_bytes = bytes.fromhex(LA_ENC_PRI)
la_sign_pri_bytes = bytes.fromhex(LA_SIGN_PRI)
pra_enc_pub_bytes = bytes.fromhex(PRA_ENC_PUB)
LA_HOST = os.getenv("LA.HOST")
PRA_HOST = os.getenv("PRA.HOST")
PCA_HOST = os.getenv("PCA.HOST")
DB_URL = os.getenv("DB_URL", "sqlite:///./test.db")
LA_ID = os.getenv("LA_ID")
# asn1decoder_path = str(
#     (Path(__file__).parent.parent.parent.parent / "scms-asn1-parser")
# )

# sys.path.append(asn1decoder_path)  # 添加上级目录

from v2xasn1encoder import V2XASN1Encoder
from v2xasn1decoder import V2XASN1Decoder
import utils
laCert = None
praCert = None
pcaCert = None
pcaCertid=None
praCertid=None
laCertId=None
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
    global laCert
    global laCertId
    global praCert
    global pcaCert
    global pcaCertid
    global praCertid
    ctl = utils.get_ctl(r)
    laCert = decoder.decodeCertificateChainSpdu(ctl, certid=LA_HOST)
    praCert = decoder.decodeCertificateChainSpdu(ctl, certid=PRA_HOST)
    pcaCert = decoder.decodeCertificateChainSpdu(ctl, certid=PCA_HOST)
    pcaCertid=bytes.fromhex(utils.sm3Hash(bytearray(encoder.encodeSPDU("Certificate", pcaCert))))
    praCertid=bytes.fromhex(utils.sm3Hash(bytearray(encoder.encodeSPDU("Certificate", praCert))))
    laCertId=bytes.fromhex(utils.sm3Hash(bytearray(encoder.encodeSPDU("Certificate", laCert))))

@app.post("/lv")
async def linkageValue(
    data: bytes = Body(..., media_type="application/octet-stream")
):
    if laCertId is None or praCertid is None or pcaCertid is None or LA_ID is None or PRA_ENC_PUB is None or PRA_ENC_PRI is None or PRA_SIGN_PUB is None or PRA_SIGN_PRI is None or PCA_ENC_PUB is None or PCA_ENC_PRI is None or PCA_SIGN_PUB is None or PCA_SIGN_PRI is None or LA_ENC_PUB is None or LA_ENC_PRI is None or LA_SIGN_PUB is None or LA_SIGN_PRI is None:
        raise ValueError("environment variable must be set and not None.")
    print('----receiving:')
    #debug

    v2xd = decoder.decodeSPDU("PraLaIndividualLinkageValueRequestSpdu",data)
    # v2xd_enckey = v2xd['content'][1]['recipients'][0][1]['encKey'][1]
    # pprint.pprint(v2xd)
    # print('la recived decrypted debug: v-t-c:', (v2xd_enckey['v'][1]+v2xd_enckey['t']+v2xd_enckey['c']).hex())
    #debug
    decoded = decoder.decodeEncData(la_enc_pri_bytes, v2xd['content'][1])
    decodedSignedV2XSecData = decoder.decodeSPDU('V2XSecData',decoded)
    pprint.pprint(decodedSignedV2XSecData)
    tbs = decoder.decodeV2XSecDataSign(decodedSignedV2XSecData)
    individualLVRequest = tbs['content'][1][1][1]
    print('la use cert sign pri:',la_sign_pri_bytes.hex())
    response = encoder.build_la_pra_linkage_value_response_spdu(signCert=laCert,
                                                                signCertId=laCertId,
                                                                recipientCertId=praCertid,
                                                                pcaCertId=pcaCertid,
                                                                laId=LA_ID,
                                                                iMin=individualLVRequest["header"]["iMin"],
                                                                iMax=individualLVRequest["header"]["iMax"],
                                                                jMax=individualLVRequest['jMax'],
                                                                numberOfFreshInd=individualLVRequest['numberOfFreshInd'],
                                                                continuationsInd=individualLVRequest['continuationsInd'],
                                                                signPri=la_sign_pri_bytes,
                                                                pcaEnc=pca_enc_pub_bytes,
                                                                encPub=la_enc_pub_bytes,
                                                                encPriv=la_enc_pri_bytes,
                                                                recipientEncCert=pra_enc_pub_bytes,
                                                                recipientEncPub=pra_enc_pub_bytes)
    return Response(
        content=response,
        media_type="application/octet-stream",
    )
init()        

    



