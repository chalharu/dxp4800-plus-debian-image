#!/usr/bin/env python3
"""Throwaway SigV4 client for the versitygw smoke S3 round-trip.

Runs on the CI host (build-tool-images.sh drives it against the serving
container): the distroless image carries no python. Standard library
only (hmac/hashlib/urllib/ssl): proves the gateway serves real S3 over
the presented TLS identity — PUT/GET byte match, LIST visibility,
DELETE removal, and AWS-shaped errors for a missing key and a missing
bucket. Any failure exits nonzero with the failing step named; secrets
never appear in output (only their presence and the request/response
shapes are reported).
"""

import argparse
import hashlib
import hmac
import ssl
import sys
import urllib.parse
import urllib.request
import xml.etree.ElementTree as ET
from datetime import UTC, datetime


def sign(key: bytes, msg: str) -> bytes:
    return hmac.new(key, msg.encode(), hashlib.sha256).digest()


def sig_headers(
    access: str,
    secret: str,
    region: str,
    method: str,
    url: str,
    payload_hash: str,
    content_type: str = "",
) -> dict:
    parsed = urllib.parse.urlparse(url)
    host = parsed.netloc
    path = parsed.path or "/"
    query = parsed.query
    now = datetime.now(UTC)
    amzdate = now.strftime("%Y%m%dT%H%M%SZ")
    datestamp = now.strftime("%Y%m%d")
    headers = {
        "host": host,
        "x-amz-content-sha256": payload_hash,
        "x-amz-date": amzdate,
    }
    if content_type:
        headers["content-type"] = content_type
    signed = ";".join(sorted(headers))
    canonical_headers = "".join(f"{k}:{headers[k]}\n" for k in sorted(headers))
    qparams = urllib.parse.parse_qsl(query, keep_blank_values=True)
    canonical_query = "&".join(
        f"{urllib.parse.quote(k, safe='')}={urllib.parse.quote(v, safe='')}"
        for k, v in sorted(qparams)
    )
    canonical = "\n".join(
        [
            method,
            urllib.parse.quote(path, safe="/~"),
            canonical_query,
            canonical_headers,
            signed,
            payload_hash,
        ]
    )
    scope = f"{datestamp}/{region}/s3/aws4_request"
    string_to_sign = "\n".join(
        [
            "AWS4-HMAC-SHA256",
            amzdate,
            scope,
            hashlib.sha256(canonical.encode()).hexdigest(),
        ]
    )
    k = sign(("AWS4" + secret).encode(), datestamp)
    k = sign(k, region)
    k = sign(k, "s3")
    k = sign(k, "aws4_request")
    signature = hmac.new(k, string_to_sign.encode(), hashlib.sha256).hexdigest()
    return {
        "Authorization": (
            f"AWS4-HMAC-SHA256 Credential={access}/{scope}, "
            f"SignedHeaders={signed}, Signature={signature}"
        ),
        "x-amz-date": amzdate,
        "x-amz-content-sha256": payload_hash,
    }


class Gateway:
    def __init__(self, endpoint: str, ca: str, access: str, secret: str, region: str):
        ctx = ssl.create_default_context(cafile=ca)
        self.opener = urllib.request.build_opener(
            urllib.request.HTTPSHandler(context=ctx)
        )
        self.endpoint = endpoint.rstrip("/")
        self.access = access
        self.secret = secret
        self.region = region

    def request(
        self, method: str, path: str, body: bytes = b"", content_type: str = ""
    ):
        url = self.endpoint + path
        payload_hash = hashlib.sha256(body).hexdigest()
        headers = sig_headers(
            self.access,
            self.secret,
            self.region,
            method,
            url,
            payload_hash,
            content_type,
        )
        req = urllib.request.Request(
            url,
            data=body or None,
            method=method,
            headers={
                **headers,
                **({"Content-Type": content_type} if content_type else {}),
            },
        )
        try:
            with self.opener.open(req, timeout=20) as resp:
                return resp.status, resp.read()
        except urllib.error.HTTPError as e:
            return e.code, e.read()

    def put_bucket(self, bucket: str):
        return self.request("PUT", f"/{bucket}/")

    def put(self, bucket: str, key: str, body: bytes):
        return self.request("PUT", f"/{bucket}/{key}", body, "application/octet-stream")

    def get(self, bucket: str, key: str):
        return self.request("GET", f"/{bucket}/{key}")

    def delete(self, bucket: str, key: str):
        return self.request("DELETE", f"/{bucket}/{key}")

    def list_buckets(self):
        return self.request("GET", "/")

    def list_objects(self, bucket: str):
        return self.request("GET", f"/{bucket}?list-type=2")


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--endpoint", required=True)
    ap.add_argument("--ca", required=True)
    ap.add_argument("--access", required=True)
    ap.add_argument("--secret", required=True)
    ap.add_argument("--region", default="us-east-1")
    args = ap.parse_args()

    gw = Gateway(args.endpoint, args.ca, args.access, args.secret, args.region)
    bucket = "smoke-roundtrip"
    key = "nested/smoke-object.bin"
    payload = b"versitygw-smoke-payload-" + bytes(range(256)) * 4

    st, _ = gw.put_bucket(bucket)
    # 200 created; 409 BucketAlreadyOwnedByYou when the bucket exists.
    if st not in (200, 409):
        print(f"FAIL create-bucket status={st}")
        return 1
    print("proof: bucket ready")

    st, _ = gw.put(bucket, key, payload)
    if st != 200:
        print(f"FAIL put status={st}")
        return 1
    print("proof: put ok")

    st, body = gw.get(bucket, key)
    if st != 200 or body != payload:
        print(f"FAIL get status={st} match={body == payload}")
        return 1
    print("proof: get byte-match ok")

    st, body = gw.list_objects(bucket)
    if st != 200:
        print(f"FAIL list-objects status={st}")
        return 1
    names = [n.text for n in ET.fromstring(body).iter() if n.tag.endswith("Key")]
    if key not in names:
        print(f"FAIL list-objects missing key (saw {names})")
        return 1
    print("proof: list contains key")

    st, body = gw.list_buckets()
    if st != 200:
        print(f"FAIL list-buckets status={st}")
        return 1
    buckets = [n.text for n in ET.fromstring(body).iter() if n.tag.endswith("Name")]
    if bucket not in buckets:
        print(f"FAIL list-buckets missing bucket (saw {buckets})")
        return 1
    print("proof: list-buckets contains bucket")

    st, _ = gw.delete(bucket, key)
    if st not in (200, 204):
        print(f"FAIL delete status={st}")
        return 1
    st, body = gw.get(bucket, key)
    if st != 404 or b"NoSuchKey" not in body:
        print(f"FAIL get-after-delete status={st} (want 404 NoSuchKey)")
        return 1
    print("proof: delete ok, get-after-delete is NoSuchKey")

    st, body = gw.get("smoke-no-such-bucket", "no-such-key")
    if st != 404 or b"NoSuchBucket" not in body:
        print(f"FAIL missing-bucket status={st} (want 404 NoSuchBucket)")
        return 1
    print("proof: missing bucket is NoSuchBucket")
    print("SMOKE-S3-OK")
    return 0


if __name__ == "__main__":
    sys.exit(main())
