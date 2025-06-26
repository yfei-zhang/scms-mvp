import base64
import os
from pprint import pprint
from typing import Annotated
from fastapi import Body, FastAPI, File, Form, Request, Response
from gmssl import sm2, sm3, sm4, func
import app.utils as utils
import sys
from pathlib import Path
from dotenv import load_dotenv


load_dotenv()
asn1decoder_path = str(
    (Path(__file__).parent.parent.parent.parent / "scms-asn1-parser" / "src")
)
print(f"Adding path: {asn1decoder_path} to sys.path")
sys.path.append(asn1decoder_path)  # 添加上级目录

from v2xasn1encoder import V2XASN1Encoder
from v2xasn1decoder import V2XASN1Decoder
from app.utils import sm2Sign, sm3Hash, generateNextDlTime, generateTimeStamp

decoder = V2XASN1Decoder()
encoder = V2XASN1Encoder()

DB_URL = os.getenv("DB_URL", "sqlite:///./test.db")

app = FastAPI(root_path="/v1")


@app.post("/reqCertGeneration")
async def request_cert_generation(
    data: bytes = Body(..., media_type="application/octet-stream")
) -> Response:
    data = bytearray(data)
    reqHash = sm3Hash(data)
    genTime = utils.generateTimeStamp()
    dlTime = utils.generateNextDlTime()
    print(f"SM3 Hash: {reqHash}")

    reqHash = bytes.fromhex(reqHash)
    # print(f"hex Hash: {reqHash.hex()}")
    V2XSecData = {}
    V2XSecData["protocolVersion"] = 3
    V2XSecData["content"] = ("signedData",)
    # V2XSecData["content"][1] += (encoder.encodeSignedData(data, reqHash), )
    RaEeCertAck = {
        "version": 1,
        "content": (
            "ee-ra",
            (
                "raEeCertAck",
                {
                    "version": 1,
                    "generationTime": genTime,
                    "requestHash": reqHash,
                    "nextDlTime": dlTime,
                },
            ),
        ),
    }

    raEeCertAck = encoder.encodeSPDU("ScmsPdu", RaEeCertAck)
    signedData = {
        "hashId": "sm3",
        "tbsData": {
            "headerInfo": {"aid": 3627},
            "payload": {
                "data": {
                    "protocolVersion": 3,
                    "content": ("unsecuredData", raEeCertAck),
                }
            },
        },
        "signer": ("certificate", [getCertificate()]),
        "signature": ("sm2Signature", {}),
    }
    tbsData = signedData["tbsData"]
    r, s = sm2Sign(
        bytes.fromhex(sm3Hash(bytearray(encoder.encodeSPDU("ToBeSignedData", tbsData))))
    )
    signedData["signature"] = (
        signedData["signature"][:1]
        + ({"rSig": bytes.fromhex(r), "sSig": bytes.fromhex(s)},)
        + signedData["signature"][2:]
    )
    V2XSecData["content"] = (
        V2XSecData["content"][:1] + (signedData,) + V2XSecData["content"][2:]
    )

    eecodeRaEeCertAckSpdu = encoder.encodeSPDU("RaEeCertAckSpdu", V2XSecData)
    return Response(
        content=eecodeRaEeCertAckSpdu, media_type="application/octet-stream"
    )





def getCertificate():
    Certificate = {
        "version": 3,
        "type": "explicit",
        "issuer": ("self", "sm3"),
        "toBeSigned": {
            "id": ("name", "pra.fve.scms.cariad-technology.cn"),
            "cracaId": b"\x00\x00\x00",
            "crlSeries": 0,
            "validityPeriod": {"duration": ("years", 30), "start": generateTimeStamp()},
            "region": ("identifiedRegion", [("countryOnly", 156)]),
            "appPermissions": [
                {
                    "aid": 3628,
                    "ssp": (
                        "opaque",
                        bytes.fromhex("00010001060001000a0014001e00280100"),
                    ),
                },
                {"aid": 3627, "ssp": ("opaque", b"\x80\x00\x01")},
            ],
            "certIssuePermissions": [
                {
                    "subjectPermissions": ("all", None),
                    "minChainLength": 2,
                    "chainLengthRange": -1,
                    "eeType": (b"\xc0", 8),
                },
                {
                    "subjectPermissions": (
                        "explicit",
                        [{"aid": 3627}, {"aid": 3628}, {"aid": 3629}],
                    ),
                    "minChainLength": 1,
                    "chainLengthRange": -1,
                    "eeType": (b"\xc0", 8),
                },
            ],
            "verifyKeyIndicator": (
                "verificationKey",
                (
                    "ecsigSm2",
                    (
                        "compressed-y-1",
                        bytes.fromhex(
                            "03c65c1c750c3a6b3d5612a842199f240758803fa5fd97fa1a6b5a237399790829"
                        ),
                    ),
                ),
            ),
        },
        "signature": ("sm2Signature", {"rSig": "", "sSig": ""}),
    }
    ToBeSignedCertificate = encoder.encodeSPDU(
        "ToBeSignedCertificate", Certificate["toBeSigned"]
    )
    r, s = sm2Sign(bytes.fromhex(sm3Hash(bytearray(ToBeSignedCertificate))))
    Certificate["signature"] = (
        Certificate["signature"][:1]
        # + ({"rSig": bytes.fromhex(r), "sSig": bytes.fromhex(s)},)
        + ({ 'rSig': b'\xe4\xca\xc3>'
                                                          b'\xd4\x8f\xb5\xac'
                                                          b'\xe7\x97l\xf1'
                                                          b'\xa0\x16\xe7\xb0'
                                                          b'\xc46\xc3\xc3'
                                                          b'v7\xb2Z'
                                                          b'\xc8v\x02\x92'
                                                          b'\xa1\xd9\xc0\x0b',
                                                  'sSig': b'}7I\xaeD\n\xb4]'
                                                          b'\x9f5y\x9b'
                                                          b'%\xbd\xb5d</\xbfu'
                                                          b'?\x0c\x9b\n'
                                                          b'O\xc1+\x13'
                                                          b'\xdb+D\xe2'},)
        + Certificate["signature"][2:]
    )
    return Certificate

@app.get("/retrieveConfig")
def getCTL():
    Certificate = getCertificate()

    unsecured_data = {
        "version": 1,
        "content": ("cert", ("certificateChain", {"others": [Certificate]})),
    }
    unsecured_data = encoder.encodeSPDU("ScmsPdu", unsecured_data)
    CTL = {
        "protocolVersion": 3,
        "content": ("unsecuredData", unsecured_data),
    }
    encodedCTL = encoder.encodeSPDU("CertificateChainSpdu", CTL)
    return Response(
        content=base64.urlsafe_b64encode(encodedCTL),
        media_type="application/octet-stream",
    )

@app.get("/retrieveCerts/requestHash/{requestHash}/iPeriod/{iPeriod}")
def retrieve_certs(requestHash: str, iPeriod: int):
    """
    Retrieve certificates based on request hash and issuance period.
    """
    # Here you would typically query your database or data source to retrieve the certificates
    # For demonstration, we will return a mock response
    V2XSecData = {}
    V2XSecData["protocolVersion"] = 3
    V2XSecData["content"] = ("encryptedData",)
    encryptedData = {
        "recipients": [],
        "ciphertext": b"",
    }
    RecipientInfo = ("symmRecipInfo", {"recipientId": "", "encKey": ""})
    ciphertext = ('sm4Ccm', {
        "nonce": b"",
        "ccmCiphertext": b"",})
    encryptedData["recipients"].append(RecipientInfo)

    # return Response(
    #     content=base64.urlsafe_b64encode(encoded_response),
    #     media_type="application/octet-stream",
    # )
