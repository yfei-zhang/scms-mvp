import base64
import os
from pprint import pprint
import shutil
from typing import Annotated
from fastapi import Body, FastAPI, File, Form, Request, Response
import binfileio
from pathlib import Path
import httpx
from common import utils as app_utils
import redis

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
PC_LOCATION= os.getenv('PC_LOCATION')
PRA_SIGN_PROXY= os.getenv('PRA.SIGN.PROXY')
if PRA_ENC_PUB is None or PRA_ENC_PRI is None or PRA_SIGN_PUB is None or PRA_SIGN_PRI is None or PCA_ENC_PUB is None or PCA_ENC_PRI is None or PCA_SIGN_PUB is None or PCA_SIGN_PRI is None or LA_ENC_PUB is None or LA_ENC_PRI is None or LA_SIGN_PUB is None or LA_SIGN_PRI is None:
        raise ValueError("environment variable must be set and not None.")
if PRA_HOST is None or LA_HOST is None or PCA_HOST is None:
    raise EnvironmentError("One or more required environment variables (PRA.HOST, LA.HOST, PCA.HOST) are not set.")
# asn1decoder_path = str(
#     (Path(__file__).parent.parent.parent.parent / "scms-asn1-parser")
# )

# sys.path.append(asn1decoder_path)  # 添加上级目录

# current_dir = str(Path(__file__).parent.parent.parent)
# if current_dir not in sys.path:
#     sys.path.append(current_dir)


from v2xasn1encoder import V2XASN1Encoder
from v2xasn1decoder import V2XASN1Decoder
import utils
decoder = V2XASN1Decoder()
encoder = V2XASN1Encoder()
app = FastAPI(root_path="/v1")
pool = redis.ConnectionPool(host='localhost', port=6379, db=0, decode_responses=True)
r = redis.Redis(connection_pool=pool)
g_jMax = 20
praCert = None
laCert = None
praCertId=None
laCertId=None
PRA_SIGN_PRI_BIN = bytes.fromhex(PRA_SIGN_PRI)
PRA_SIGN_PUB_BIN = bytes.fromhex(PRA_SIGN_PUB)
PRA_ENC_PRI_BIN = bytes.fromhex(PRA_ENC_PRI)
PRA_ENC_PUB_BIN = bytes.fromhex(PRA_ENC_PUB)
LA_ENC_PUB_BIN = bytes.fromhex(LA_ENC_PUB)
LA_SIGN_PUB_BIN = bytes.fromhex(LA_SIGN_PUB)
LA_SIGN_PRI_BIN = bytes.fromhex(LA_SIGN_PRI)
PCA_SIGN_PRI_BIN = bytes.fromhex(PCA_SIGN_PRI)
PCA_SIGN_PUB_BIN = bytes.fromhex(PCA_SIGN_PUB)
PCA_ENC_PUB_BIN = bytes.fromhex(PCA_ENC_PUB)
def init():
    
    if PRA_ENC_PUB is None or PRA_ENC_PRI is None or PRA_SIGN_PUB is None or PRA_SIGN_PRI is None or PCA_ENC_PUB is None or PCA_ENC_PRI is None or PCA_SIGN_PUB is None or PCA_SIGN_PRI is None or LA_ENC_PUB is None or LA_ENC_PRI is None or LA_SIGN_PUB is None or LA_SIGN_PRI is None:
        raise ValueError("environment variable must be set and not None.")
    if PRA_HOST is None or LA_HOST is None or PCA_HOST is None:
        raise EnvironmentError("One or more required environment variables (PRA.HOST, LA.HOST, PCA.HOST) are not set.")
    global praCert
    global laCert
    global praCertId
    global laCertId
    ctl = getCTL().body
    praCert = decoder.decodeCertificateChainSpdu(ctl, certid=PRA_HOST)
    laCert = decoder.decodeCertificateChainSpdu(ctl, certid=LA_HOST)
    laCertId=bytes.fromhex(utils.sm3Hash(bytearray(encoder.encodeSPDU("Certificate", laCert))))
    praCertId=bytes.fromhex(utils.sm3Hash(bytearray(encoder.encodeSPDU("Certificate", praCert))))


@app.post("/reqCertGeneration")
async def request_cert_generation(data: bytes = Body(..., media_type="application/octet-stream")) -> Response:

    
    decoded = decoder.decodeEeRaCertReqSpdu(data)
    eeRaCertRequest = decoded[1]['content'][1][1]
    original = eeRaCertRequest['additionalParams'][1]
    ke = original['encryptionExpansion'][1].hex()
    p = (original['encryptionKey']['publicKey'][1][1]['x']+original['encryptionKey']['publicKey'][1][1]['y']).hex()
    ks = original['signingExpansion'][1].hex()
    a = (eeRaCertRequest['tbsCert']['verifyKeyIndicator'][1][1][1]['x']+eeRaCertRequest['tbsCert']['verifyKeyIndicator'][1][1][1]['y']).hex()
    
    reqHash = utils.sm3Hash(bytearray(data),8)
    utils.addEeracertreq(reqHash, ks, ke, a, p)
    eecodeRaEeCertAckSpdu = encoder.encodeRaEeCertAckSpdu(praCert, praCertId, bytes.fromhex(reqHash), PRA_SIGN_PRI_BIN, PRA_SIGN_PUB_BIN)
    return Response(content=eecodeRaEeCertAckSpdu, media_type="application/octet-stream")

@app.get("/retrieveConfig")
def getCTL():
    ctl = utils.get_ctl(r)
    # ctl = None  # for testing, always get new ctl
    if ctl is None:
               
        keysList = [(PRA_HOST, PRA_SIGN_PRI_BIN, PRA_SIGN_PUB_BIN, PRA_ENC_PUB_BIN),
                    (LA_HOST, LA_SIGN_PRI_BIN, LA_SIGN_PUB_BIN, LA_ENC_PUB_BIN),
                    (PCA_HOST, PCA_SIGN_PRI_BIN, PCA_SIGN_PUB_BIN, PCA_ENC_PUB_BIN)]
        encodedCTL = encoder.encodeCTL(keysList)
        ctl = base64.urlsafe_b64encode(encodedCTL)
        with httpx.Client(verify=False) as client:
            la_url = f"{PRA_SIGN_PROXY}"
            
            response = client.post(la_url, content= ctl, headers={"Content-Type": "application/octet-stream"},timeout=30.0)
            if response.status_code != 200:
                raise Exception(f"Error sign ctl: {response.status_code} - {response.text}")
            ctl = response.content
        utils.store_ctl(r, ctl)
    return Response(
        content=ctl,
        media_type="application/octet-stream",
    )

@app.get("/retrieveCerts/requestHash/{requestHash}/iPeriod/{iPeriod}")
async def retrieve_certs(requestHash: str, iPeriod: int):
    result = utils.getEeracertreq(requestHash)
    if not result:
        return Response(status_code=414)
    pc = utils.getpc(PC_LOCATION,requestHash,iPeriod)
    if not pc:
        
        if PRA_HOST is None or PCA_HOST is None:
            raise ValueError("PRA_HOST and PCA_HOST environment variables must be set and not None.")
        # ctl = getCTL().body

        
        if laCertId is None or praCertId is None or PRA_ENC_PUB is None or PRA_ENC_PRI is None or PRA_SIGN_PUB is None or PRA_SIGN_PRI is None or PCA_ENC_PUB is None or PCA_ENC_PRI is None or PCA_SIGN_PUB is None or PCA_SIGN_PRI is None or LA_ENC_PUB is None or LA_ENC_PRI is None or LA_SIGN_PUB is None or LA_SIGN_PRI is None:
            raise ValueError("environment variable must be set and not None.")
        numberOfFreshInd = 0
        continuationsInd = []
        
        reqhash, ks, ke, a, p,i, lci  = result
        # print("reqhash, ks, ke, a, p,i, lci:", reqhash, ks.hex(), ke.hex(), a.hex(), p.hex(),i, lci)
        if reqhash is None or type(reqhash) is not str or ks is None or type(ks) is not str \
                    or ke is None or type(ke) is not str or a is None or type(a) is not str or p is None or type(p) is not str:
                    raise ValueError('reqhash, ks,ke,a,p must not be None')
        if i==-1 and lci == -1:
            numberOfFreshInd = 1
        else:
            if type(lci) is not int:
                raise TypeError('lci must be type of int')
            continuationsInd.append(encoder.encodeSM2Enc(laCertId, LA_ENC_PUB_BIN,lci.to_bytes(4,'big')))
            
        encoded_req = encoder.build_pra_la_individual_request(signCert=praCert,
                                                              signCertId=praCertId,
                                                              signPriv=PRA_SIGN_PRI_BIN,
                                                              signPub=PRA_SIGN_PUB_BIN,
                                                              recipientCertId=laCertId,
                                                              iMin=iPeriod,
                                                              iMax=iPeriod,
                                                              praId=PRA_HOST,
                                                              pcaId=PCA_HOST,
                                                             jMax=g_jMax,
                                                             numberOfFreshInd=numberOfFreshInd,
                                                             continuationsInd=continuationsInd,
                                                            recipientPub=LA_ENC_PUB_BIN
        )
        async with httpx.AsyncClient() as client:
            
            la_url = f"http://{LA_HOST}/v1/lv"
            response = await client.post(la_url, content= encoded_req, headers={"Content-Type": "application/octet-stream"},timeout=30.0)
            if response.status_code != 200:
                raise Exception(f"Error retrieving lv: {response.status_code} - {response.text}")
            data = response.content
            encdeddata = decoder.decodeSPDU('V2XSecData',data)
            signeddata = decoder.decodeEncData(PRA_ENC_PRI_BIN,encdeddata['content'][1])
            
            decodedSignedData = decoder.decodeSPDU('V2XSecData',signeddata)
            # pprint(decodedSignedData)
            scmspdu = decoder.decodeV2XSecDataSign(decodedSignedData)
            laPraLinkageValueResponse = scmspdu['content'][1][1]
            iMax = laPraLinkageValueResponse['iMax']
            iMin = laPraLinkageValueResponse['iMin']
            ilvs = laPraLinkageValueResponse['individualLVs'][0]
            jMax = ilvs["jMax"]
            values = ilvs["values"]
            
            lci = int.from_bytes(decoder.decodeEncData(PRA_ENC_PRI_BIN, ilvs['linkageChainId']),byteorder='big')
            # ls0 = utils.getLciFromLv(lci)
            for i in range(iMin, iMax+1):
                for j in range(jMax):
                    EncryptedIndividualLV = encoder.encodeSPDU("EncryptedIndividualLV",values[i-iMin][j])
                    utils.add_lv(lci, EncryptedIndividualLV, i,j )
            pca_url =  f"http://{PCA_HOST}/v1/raAcaCertRequest"
            for j in range(jMax):
                tbs_cert = {
                    "id": ('linkageData',
                        {
                                'iCert':iPeriod,
                                'linkage-value':b'\x00\x00\x00\x00\x00\x00\x00\x00\x00', 
                                # 'group-linkage-value': {}
                            }
                        ),  # CertificateId示例
                    "cracaId": b"\x00\x00\x00",  # HashedId3示例
                    "crlSeries": 0,
                    "appPermissions": [ {'aid': 3616},
                                        {'aid': 111},
                                        {'aid': 112},
                                        {'aid': 113},
                                        {'aid': 114},
                                        {'aid': 3617},
                                        {'aid': 3624},
                                        {'aid': 3629} ],
                    # "certRequestPermissions": [],
                    # "certIssuePermissions": [],
                    # "encryptionKey": {
                    #     "supportedSymmAlg": "sm4Ccm",
                    #     "publicKey": (
                    #         "ecencSm2",utils.compress_public_key(bytes.fromhex(B))
                    #     ),
                    # },
                    'region': ('identifiedRegion', [('countryOnly', 156)]),
                    "validityPeriod": {
                        "start": utils.generateTimeStamp(i),  # 使用utils函数获取有效期开始时间
                        "duration": ("hours", 24 * 7),  # 1天
                    },
                    "verifyKeyIndicator": (
                        "verificationKey",
                    ( 'ecsigSm2', ('compressed-y-0',b'\x00'*32),  # 压缩公钥示例
                    ))
                }
                req = encoder.build_ra_aca_cert_request_spdu(tbs_cert, encrypted_individual_lv=values[0][j],
                                                             signCert=praCert,
                                                             signCertId=praCertId,
                                                             signPriv=PRA_SIGN_PRI_BIN,
                                                             signPub=PRA_SIGN_PUB_BIN,
                                                              i= iPeriod,
                                                              j= j,
                                                              ks= bytes.fromhex(ks),
                                                              ke= bytes.fromhex(ke),
                                                              A= bytes.fromhex(a),
                                                              P= bytes.fromhex(p))
                resp = await client.post(pca_url, params={"j":j}, content= req, headers={"Content-Type": "application/octet-stream"},timeout=60.0)
                if resp.status_code != 200:
                    raise Exception(f"Error retrieving raAcaCertRequest: {resp.status_code} - {resp.text}")
                data = resp.content
                decoded_bytes = decoder.decodeSPDU("AcaRaCertResponseSpdu",data)
                # print('receiving pca resp:::')
                # pprint(decoded_bytes)
                scmspdu = decoder.decodeSPDU('ScmsPdu', decoded_bytes['content'][1]['tbsData']['payload']['data']['content'][1])
                
                acaResponse = encoder.encodeSPDU("AcaResponse",scmspdu['content'][1][1]['acaResponse'])
                # debug
                # d_acaResp = decoder.decodeSPDU("AcaResponse", acaResponse)
                # pprint(decoder.decodeV2XSecDataSign(d_acaResp[1]))
                binfileio.writebinfile(f'{PC_LOCATION}/{requestHash}/{iPeriod}/{hex(iPeriod)[2:]}_{hex(j)[2:]}', acaResponse)
            binfileio.writebinfile(f'{PC_LOCATION}/{requestHash}/{iPeriod}/{hex(iPeriod)[2:]}.info', encoder.encodeRaEeCertInfoSpdu(iPeriod,requestHash))   
            utils.zip_files(f'{PC_LOCATION}/{requestHash}/{iPeriod}', f'{PC_LOCATION}/{requestHash}/{requestHash}_{hex(iPeriod)[2:]}.zip')
            shutil.rmtree(f'{PC_LOCATION}/{requestHash}/{iPeriod}')
            utils.updateEeracertreq(reqhash=reqhash, i=iMax, lci=lci)
    return Response(
                content=utils.getpc(PC_LOCATION,requestHash,iPeriod),
                media_type="application/octet-stream",
            )
init()