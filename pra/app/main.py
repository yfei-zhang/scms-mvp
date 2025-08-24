import base64
import os
from pprint import pprint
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
# print(f'current_dir: {current_dir}')
# print(f"sys.path: {sys.path}")
from v2xasn1encoder import V2XASN1Encoder
from v2xasn1decoder import V2XASN1Decoder
import utils
decoder = V2XASN1Decoder()
encoder = V2XASN1Encoder()
app = FastAPI(root_path="/v1")
pool = redis.ConnectionPool(host='localhost', port=6379, db=0, decode_responses=True)
r = redis.Redis(connection_pool=pool)
g_jMax = 20
cert = None
rcert = None
certid=None
rcertid=None
def init():
    
    if PRA_ENC_PUB is None or PRA_ENC_PRI is None or PRA_SIGN_PUB is None or PRA_SIGN_PRI is None or PCA_ENC_PUB is None or PCA_ENC_PRI is None or PCA_SIGN_PUB is None or PCA_SIGN_PRI is None or LA_ENC_PUB is None or LA_ENC_PRI is None or LA_SIGN_PUB is None or LA_SIGN_PRI is None:
        raise ValueError("environment variable must be set and not None.")
    if PRA_HOST is None or LA_HOST is None or PCA_HOST is None:
        raise EnvironmentError("One or more required environment variables (PRA.HOST, LA.HOST, PCA.HOST) are not set.")
    global cert
    global rcert
    global certid
    global rcertid
    ctl = getCTL().body
    
    cert = decoder.decodeCertificateChainSpdu(ctl, certid=PRA_HOST)
    rcert = decoder.decodeCertificateChainSpdu(ctl, certid=LA_HOST)
    rcertid=bytes.fromhex(utils.sm3Hash(bytearray(encoder.encodeSPDU("Certificate", rcert)), 8))
    certid=bytes.fromhex(utils.sm3Hash(bytearray(encoder.encodeSPDU("Certificate", cert)), 8))


@app.post("/reqCertGeneration")
async def request_cert_generation(data: bytes = Body(..., media_type="application/octet-stream")) -> Response:

    print(f"Received data for certificate generation: {data[:50]}... (length: {len(data)})")
    decoded = decoder.decodeEeRaCertReqSpdu(data)
    eeRaCertRequest = decoded[1]['content'][1][1]
    original = eeRaCertRequest['additionalParams'][1]
    ke = original['encryptionExpansion'][1].hex()
    p = (original['encryptionKey']['publicKey'][1][1]['x']+original['encryptionKey']['publicKey'][1][1]['y']).hex()
    ks = original['signingExpansion'][1].hex()
    a = (eeRaCertRequest['tbsCert']['verifyKeyIndicator'][1][1][1]['x']+eeRaCertRequest['tbsCert']['verifyKeyIndicator'][1][1][1]['y']).hex()
    print(len(a))
    reqHash = utils.sm3Hash(bytearray(data),8)
    utils.addEeracertreq(reqHash, ks, ke, a, p)
    eecodeRaEeCertAckSpdu = encoder.encodeRaEeCertAckSpdu(cert, bytes.fromhex(reqHash), PRA_SIGN_PRI, PRA_SIGN_PUB, )
    return Response(content=eecodeRaEeCertAckSpdu, media_type="application/octet-stream")

@app.get("/retrieveConfig")
def getCTL():
    ctl = utils.get_ctl(r)
    if ctl is None:
               
        keysList = [(PRA_HOST, PRA_SIGN_PRI, PRA_SIGN_PUB, PRA_ENC_PUB),
                    (LA_HOST, LA_SIGN_PRI, LA_SIGN_PUB, LA_ENC_PUB),
                    (PCA_HOST, PCA_SIGN_PRI, PCA_SIGN_PUB, PCA_ENC_PUB)]
        encodedCTL = encoder.encodeCTL(keysList)
        ctl = base64.urlsafe_b64encode(encodedCTL)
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
        print('-------need to retrieve from la and pca')
        if PRA_HOST is None or PCA_HOST is None:
            raise ValueError("PRA_HOST and PCA_HOST environment variables must be set and not None.")
        # ctl = getCTL().body
        # cert = decoder.decodeCertificateChainSpdu(ctl, certid=PRA_HOST)
        # pprint(cert)
        if PRA_ENC_PUB is None or PRA_ENC_PRI is None or PRA_SIGN_PUB is None or PRA_SIGN_PRI is None or PCA_ENC_PUB is None or PCA_ENC_PRI is None or PCA_SIGN_PUB is None or PCA_SIGN_PRI is None or LA_ENC_PUB is None or LA_ENC_PRI is None or LA_SIGN_PUB is None or LA_SIGN_PRI is None:
            raise ValueError("environment variable must be set and not None.")
        numberOfFreshInd = 0
        continuationsInd = []
        
        reqhash, ks, ke, a, p,i, lci  = result
        # print(reqhash, ks, ke, a, p,i, lci)
        if i==-1 and lci == -1:
            numberOfFreshInd = 1
        else:
            if type(lci) is not int:
                raise TypeError('lci must be type of int')
            continuationsInd.append(encoder.encodeSM2Enc(rcertid,PRA_ENC_PRI, LA_ENC_PUB,lci.to_bytes(4,'big')))
            pprint(continuationsInd)
        encoded_req = encoder.build_pra_la_individual_request(cert=cert,recipientCert=rcertid,iMin=iPeriod,
            iMax=iPeriod,
            praId=PRA_HOST,
            pcaId=PCA_HOST,
            jMax=g_jMax,
            numberOfFreshInd=numberOfFreshInd,
            continuationsInd=continuationsInd,
            pubKey=PRA_ENC_PUB,
            privKey= PRA_ENC_PRI,
            recipientKey=LA_ENC_PUB
        )

        async with httpx.AsyncClient() as client:
            la_url = f"http://{LA_HOST}/v1/lv"
            # print(f"Sending request to LA: {la_url}")
            response = await client.post(la_url, content= encoded_req, headers={"Content-Type": "application/octet-stream"},timeout=30.0)
            if response.status_code != 200:
                raise Exception(f"Error retrieving lv: {response.status_code} - {response.text}")
            data = response.content
            decoded = decoder.decodeV2XSecDataEnc(data,PRA_ENC_PUB, PRA_ENC_PRI)
            scmspdu = decoder.decodeV2XSecDataSign(decoded)
            laPraLinkageValueResponse = scmspdu['content'][1][1]
            iMax = laPraLinkageValueResponse['iMax']
            iMin = laPraLinkageValueResponse['iMin']
            ilvs = laPraLinkageValueResponse['individualLVs'][0]
            jMax = ilvs["jMax"]
            values = ilvs["values"]
            
            lci = int.from_bytes(decoder.decodeEncData(PRA_ENC_PUB, PRA_ENC_PRI, ilvs['linkageChainId']),byteorder='big')
            ls0 = utils.getLci(lci)
            for i in range(iMin, iMax+1):
                for j in range(jMax):
                    EncryptedIndividualLV = encoder.encodeSPDU("EncryptedIndividualLV",values[i-iMin][j])
                    print(ls0,lci,EncryptedIndividualLV.hex(),i,j)
                    
                    
                    utils.add_lv(ls0[0] if ls0 is not None and type(ls0) is tuple else lci, EncryptedIndividualLV, i,j )
            pca_url =  f"http://{PCA_HOST}/v1/raAcaCertRequest"
            for j in range(jMax):
                req = encoder.build_ra_aca_cert_request_spdu(values[0][j],cert,PRA_SIGN_PRI,PRA_SIGN_PUB, iPeriod,j,ks,ke,a,p)
                resp = await client.post(pca_url, content= req, headers={"Content-Type": "application/octet-stream"},timeout=60.0)
                if resp.status_code != 200:
                    raise Exception(f"Error retrieving raAcaCertRequest: {resp.status_code} - {resp.text}")
                data = resp.content
                decoded = decoder.decodeSPDU("AcaRaCertResponseSpdu",data)
                # print('++++++++++pca response',decoded)
                scmspdu = decoder.decodeSPDU('ScmsPdu', decoded['content'][1]['tbsData']['payload']['data']['content'][1])
                
                acaResponse = encoder.encodeSPDU("AcaResponse",scmspdu['content'][1][1]['acaResponse'])
                binfileio.writebinfile(f'{PC_LOCATION}/{requestHash}/{iPeriod}/{hex(iPeriod)[2:]}_{hex(j)[2:]}', acaResponse)
            pc = utils.zip_files(f'{PC_LOCATION}/{requestHash}/{iPeriod}', f'{PC_LOCATION}/{requestHash}/{requestHash}_{hex(iPeriod)[2:]}.zip')
            utils.updateEeracertreq(reqhash=reqhash, i=iMax, lci=lci)
    return Response(
                content=pc,
                media_type="application/octet-stream",
            )
init()