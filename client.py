"""
client.py
Simple CLI helper to:
- generate a keypair
- sign a vote or file-hash payload and post to a node
"""

import json
import requests
import argparse
from getpass import getpass

# cryptography
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec


# --- local key utilities (same as server) ---
def generate_keypair():
    private_key = ec.generate_private_key(ec.SECP256R1())
    private_pem = private_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    ).decode("utf-8")
    public_pem = (
        private_key.public_key()
        .public_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PublicFormat.SubjectPublicKeyInfo,
        )
        .decode("utf-8")
    )
    return private_pem, public_pem


def sign_bytes(private_pem: str, message_bytes: bytes) -> str:
    private_key = serialization.load_pem_private_key(
        private_pem.encode("utf-8"), password=None
    )
    signature = private_key.sign(message_bytes, ec.ECDSA(hashes.SHA256()))
    return signature.hex()


# ---------- CLI ----------
def main():
    parser = argparse.ArgumentParser(
        description="Client helper for blockchain voting demo"
    )
    parser.add_argument(
        "--node", default="http://127.0.0.1:5000", help="Flask node base URL"
    )
    sub = parser.add_subparsers(dest="cmd")

    gen = sub.add_parser("gen", help="Generate a new keypair locally")
    gen.add_argument("--out", help="Write keys to a file prefix (priv.pem/pub.pem)")

    vote = sub.add_parser("vote", help="Create and send a vote transaction")
    vote.add_argument(
        "--private",
        required=True,
        help="Path to file with private PEM, or paste 'INLINE:...'",
    )
    vote.add_argument("--candidate", required=True, help="Candidate name (string)")

    filetx = sub.add_parser(
        "file", help="Create and send a file-hash verification transaction"
    )
    filetx.add_argument(
        "--private", required=True, help="Private PEM file or 'INLINE:...'"
    )
    filetx.add_argument(
        "--file-hash", required=True, help="File SHA-256 hex to register on chain"
    )

    args = parser.parse_args()

    if args.cmd == "gen":
        priv, pub = generate_keypair()
        print("----- PRIVATE KEY (keep secret!) -----")
        print(priv)
        print("----- PUBLIC KEY -----")
        print(pub)
        if args.out:
            with open(args.out + "_priv.pem", "w") as f:
                f.write(priv)
            with open(args.out + "_pub.pem", "w") as f:
                f.write(pub)
            print(f"Saved to {args.out}_priv.pem and {args.out}_pub.pem")
        return

    if args.cmd in ("vote", "file"):
        # load private key
        priv_arg = args.private
        if priv_arg.startswith("INLINE:"):
            private_pem = priv_arg[len("INLINE:") :]
        else:
            with open(priv_arg, "r") as f:
                private_pem = f.read()

        if args.cmd == "vote":
            payload = {"candidate": args.candidate}
            tx_type = "vote"
        else:
            payload = {"file_hash": args.file_hash}
            tx_type = "file"

        payload_bytes = json.dumps(payload, sort_keys=True).encode("utf-8")
        signature_hex = sign_bytes(private_pem, payload_bytes)
        # derive public key from private to send along (so server can verify)
        # load private key again and get public pem
        priv_obj = serialization.load_pem_private_key(
            private_pem.encode("utf-8"), password=None
        )
        public_pem = (
            priv_obj.public_key()
            .public_bytes(
                encoding=serialization.Encoding.PEM,
                format=serialization.PublicFormat.SubjectPublicKeyInfo,
            )
            .decode("utf-8")
        )

        tx = {
            "type": tx_type,
            "payload": payload,
            "signature": signature_hex,
            "pubkey": public_pem,
        }

        resp = requests.post(f"{args.node}/transactions/new", json=tx)
        try:
            print(resp.status_code, resp.json())
        except Exception:
            print(resp.status_code, resp.text)
        return

    parser.print_help()


if __name__ == "__main__":
    main()
