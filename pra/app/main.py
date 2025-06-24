import os
from typing import Annotated
from fastapi import Body, FastAPI, File, Form, Request, Response, UploadFile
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
        "signer": ("certificate",),
        "signature": ("sm2Signature",),
    }
    tbsData = signedData["tbsData"]
    r, s = sm2Sign(sm3Hash(bytearray(encoder.encodeSPDU("ToBeSignedData", tbsData))))
    signedData["signature"] = (
        signedData["signature"][:1]
        + {"rSig": bytes.fromhex(r), "sSig": bytes.fromhex(s)}
        + signedData["signature"][2:]
    )
    V2XSecData["content"] = (
        V2XSecData["content"][:1] + (signedData,) + V2XSecData["content"][2:]
    )
    eecodeRaEeCertAckSpdu = encoder.encodeSPDU("RaEeCertAckSpdu", V2XSecData)
    return Response(
        content=eecodeRaEeCertAckSpdu, media_type="application/octet-stream"
    )


@app.get("/retrieveConfig")
def genCTL():
    Certificate = {
        "version": 3,
        "type": "explicit",
        "issuer": ("self", "sm3"),
        "toBeSigned": {
            "id": ("name", "pra.fve.scms.cariad-technology.cn"),
            "cracaId": bytes.fromhex("000000"),
            "crlSeries": 0,
            "validityPeriod": {"start": generateTimeStamp(), "duration": ("years", 30)},
            "region": ("identifiedRegion", [("countryOnly", 156)]),
            "appPermissions": [
                {
                    "aid": 3628,
                    "ssp": (
                        "opaque",
                        bytes.fromhex("00010001060001000a0014001e00280100"),
                    ),
                },
                {"aid": 3627, "ssp": ("opaque", bytes.fromhex("800001"))},
            ],
            "certIssuePermissions": [
                {
                    "subjectPermissions": ("all", None),
                    "minChainLength": 2,
                    "chainLengthRange": -1,
                    "eeType": (bytes.fromhex("c0"), 8),
                },
                {
                    "subjectPermissions": (
                        "explicit",
                        [{"aid": 3627}, {"aid": 3628}, {"aid": 3629}],
                    ),
                    "minChainLength": 1,
                    "chainLengthRange": -1,
                    "eeType": (bytes.fromhex("c0"), 8),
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
        + ({"rSig": bytes.fromhex(r), "sSig": bytes.fromhex(s)},)
        + Certificate["signature"][2:]
    )
    unsecured_data = {
        "version": 1,
        "content": ("cert", ("certificateChain", {"others": [Certificate]})),
    }
    unsecured_data = encoder.encodeSPDU("ScmsPdu", unsecured_data)
    CTL = {
        "protocolVersion": 3,
        "content": (
            "unsecuredData",
            unsecured_data
        ),
    }
    encodedCTL = encoder.encodeSPDU("CertificateChainSpdu", CTL)
    return Response(content=encodedCTL, media_type="application/octet-stream")
