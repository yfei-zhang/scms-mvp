import base64
import os
from pprint import pprint
from typing import Annotated
from fastapi import Body, FastAPI, File, Form, Request, Response
from gmssl import sm2, sm3, sm4, func
import sys
from pathlib import Path

import httpx
from app import utils
utils.loadEnv()
SIGN_PRI = os.getenv("SIGN_PRI_HEX")
SIGN_PUB = os.getenv("SIGN_PUB_HEX")
LA_HOST = os.getenv("LA_HOST", "https://la.scms-fve.cariad-technology.cn/v1")
DB_URL = os.getenv("DB_URL", "sqlite:///./test.db")
asn1decoder_path = str(
    (Path(__file__).parent.parent.parent.parent / "scms-asn1-parser")
)
print(f"Adding path: {asn1decoder_path} to sys.path")
sys.path.append(asn1decoder_path)  # 添加上级目录

# Ensure the current directory is in sys.path for local imports
current_dir = str(Path(__file__).parent)
if current_dir not in sys.path:
    sys.path.append(current_dir)

from v2xasn1encoder import V2XASN1Encoder
from v2xasn1decoder import V2XASN1Decoder

decoder = V2XASN1Decoder()
encoder = V2XASN1Encoder()
app = FastAPI(root_path="/v1")


def getCertificates():
    """
    Retrieve a certificate.
    This is a placeholder function that should be replaced with actual logic to retrieve a certificate.
    """
    bytes_ctl = getCTL()
    decoded = decoder.decodeCertificateChainSpdu(bytes_ctl.body)
    unsecured = decoded[-1]
    
    certs = unsecured["content"][1][1]["others"]
    return certs

@app.post("/reqCertGeneration")
async def request_cert_generation(data: bytes = Body(..., media_type="application/octet-stream")) -> Response:

    eecodeRaEeCertAckSpdu = encoder.encodeRaEeCertAckSpdu(data, SIGN_PRI, SIGN_PUB)
    return Response(content=eecodeRaEeCertAckSpdu, media_type="application/octet-stream")





# def createPraLaRequest(
#     iMin: int,
#     iMax: int,
#     praId: str,
#     pcaId: str,
#     jMax: int,
#     numberOfFreshInd: int,
#     continuationsInd,
# ):
#     """
#     Create a PRA-LA request.
#     """
#     PraLaRequestHeader = {"iMin": iMin, "iMax": iMax, "praId": praId, "pcaId": pcaId}

#     certs = getCertificates()
#     receiptid = None
#     if len(certs) > 0:
#         for cert in certs:
#             receiptid = utils.sm3Hash(
#                 bytearray(encoder.encodeSPDU("Certificate", cert))
#             )[-16:]
#         if receiptid is None:
#             return None
#     else:
#         return None
#     EccP256CurvePoint = ("compressed-y-0", b"\x00")  # Placeholder for actual ECC point
#     EncryptedDataEncryptionKey = ("ecencSm2", {"v": EccP256CurvePoint, "t": b"", "c": b""})
#     certRecipInfo = {"recipientId": bytes.fromhex(receiptid), "encKey": EncryptedDataEncryptionKey}
#     RecipientInfo = ("certRecipInfo", certRecipInfo)
    
#     SymmetricCiphertext = ("sm4Ccm", utils.sm4_ccm_encrypt(continuationsInd))
#     EncryptedData = {"recipients": [RecipientInfo], "ciphertext": SymmetricCiphertext}
#     PraLaIndividualLinkageValueRequest = {
#         "header": PraLaRequestHeader,
#         "jMax": jMax,
#         "numberOfFreshInd": numberOfFreshInd,
#         "continuationsInd": EncryptedData,
#     }
    
#     V2XSecData_Signed = {
#         "hashId": "sm3",
#         "tbsData": {
#             "headerInfo": {"aid": 3627},
#             "payload": {
#                 "data": {"content": ("unsecuredData", PraLaIndividualLinkageValueRequest)},
#             },
#         },
#         "signer": (
#             "certificate",
#             [genCertificate("pra.scms-fve.cariad-technology.cn")],
#         ),
#         "signature": ("sm2Signature", {}),
#     }
    
#     V2XSecData_Encrypted = {}
#     V2XSecData_Encrypted["protocolVersion"] = 3
#     V2XSecData_Encrypted["content"] = ("encryptedData", EncryptedData)

#     PraLaIndividualLinkageValueRequestSpdu = encoder.encodeSPDU("PraLaIndividualLinkageValueRequestSpdu", V2XSecData_Encrypted)
#     return PraLaIndividualLinkageValueRequestSpdu

@app.get("/retrieveConfig")
def getCTL():
    encodedCTL = encoder.encodeCTL(SIGN_PRI, SIGN_PUB)
    return Response(
        content=base64.urlsafe_b64encode(encodedCTL),
        media_type="application/octet-stream",
    )


@app.get("/retrieveCerts/requestHash/{requestHash}/iPeriod/{iPeriod}")
async def retrieve_certs(requestHash: str, iPeriod: int):
    """
    Retrieve certificates based on request hash and issuance period.
    """
    encoded_req = encoder.encodePraLaIndividual_request(
        iMin=0,
        iMax=0,
        praId="pra.scms-fve.cariad-technology.cn",
        pcaId="pca.scms-fve.cariad-technology.cn",
        jMax=1,
        numberOfFreshInd=1,
        continuationsInd=[],
    )


    async with httpx.AsyncClient() as client:
        response = await client.post(LA_HOST+ "/v1/lv", content= encoded_req, headers={"Content-Type": "application/octet-stream"})
        if response.status_code != 200:       
            
            raise Exception(f"Error retrieving lv: {response.status_code} - {response.text}")
        data = response.content
        decoded = decoder.decodePraLaIndividualLinkageValueRequest(data)
        individualLVRequest = decoded["content"][1][1][1]
        pprint(individualLVRequest, indent=2)

        return Response(
            content=encoded_req,
            media_type="application/octet-stream",
        )
