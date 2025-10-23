"""
app.py
Minimal blockchain-backed voting / file-verification Flask node.
NOT for production use. Educational/demo purposes only.
"""

import json
import time
import hashlib
from uuid import uuid4
from urllib.parse import urlparse

import requests
from flask import Flask, jsonify, request, render_template

# Cryptography imports
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.exceptions import InvalidSignature

app = Flask(__name__, template_folder="templates")


# ---------------------------------------------------------------------
# Utilities: Key generation, sign, verify (ECDSA over SECP256R1)
# ---------------------------------------------------------------------
def generate_keypair():
    """Return (private_pem_str, public_pem_str)"""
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
    """
    Sign message_bytes using private_pem, return signature hex string.
    """
    private_key = serialization.load_pem_private_key(
        private_pem.encode("utf-8"), password=None
    )
    signature = private_key.sign(message_bytes, ec.ECDSA(hashes.SHA256()))
    return signature.hex()


def verify_signature(public_pem: str, message_bytes: bytes, signature_hex: str) -> bool:
    try:
        public_key = serialization.load_pem_public_key(public_pem.encode("utf-8"))
        signature_bytes = bytes.fromhex(signature_hex)
        public_key.verify(signature_bytes, message_bytes, ec.ECDSA(hashes.SHA256()))
        return True
    except InvalidSignature:
        return False
    except Exception:
        return False


# ---------------------------------------------------------------------
# Blockchain implementation
# ---------------------------------------------------------------------
class Blockchain:
    def __init__(self):
        self.chain = []
        self.current_transactions = []
        self.nodes = set()
        # simple set to prevent double voting per public key (demo-level)
        self.voters_voted = set()
        # genesis block
        self.new_block(proof=100, previous_hash="1")

    def register_node(self, address: str):
        """Add a new node's address (e.g. 'http://127.0.0.1:5001')"""
        parsed = urlparse(address)
        if parsed.netloc:
            self.nodes.add(parsed.netloc)
        elif parsed.path:
            # allow passing like '127.0.0.1:5001'
            self.nodes.add(parsed.path)

    def valid_chain(self, chain):
        """Determine if a chain is valid"""
        last_block = chain[0]
        current_index = 1

        while current_index < len(chain):
            block = chain[current_index]
            # check previous hash
            if block["previous_hash"] != self.hash(last_block):
                return False
            # check proof
            if not self.valid_proof(
                last_block["proof"], block["proof"], block["previous_hash"]
            ):
                return False
            last_block = block
            current_index += 1
        return True

    def resolve_conflicts(self):
        """
        Consensus algorithm:
        Replace our chain with the longest valid one in the network.
        """
        neighbours = self.nodes
        new_chain = None
        max_length = len(self.chain)

        for node in neighbours:
            try:
                resp = requests.get(f"http://{node}/chain", timeout=3)
                if resp.status_code == 200:
                    length = resp.json().get("length")
                    chain = resp.json().get("chain")
                    if (
                        length
                        and chain
                        and length > max_length
                        and self.valid_chain(chain)
                    ):
                        max_length = length
                        new_chain = chain
            except Exception:
                # ignore node if unreachable
                continue

        if new_chain:
            self.chain = new_chain
            return True
        return False

    def new_block(self, proof: int, previous_hash: str = None):
        """
        Create a new Block and add it to the chain
        """
        block = {
            "index": len(self.chain) + 1,
            "timestamp": time.time(),
            "transactions": self.current_transactions.copy(),
            "proof": proof,
            "previous_hash": previous_hash or self.hash(self.chain[-1]),
        }
        # reset current transactions, append block
        self.current_transactions = []
        self.chain.append(block)
        return block

    def new_transaction(
        self, tx_type: str, payload: dict, signature_hex: str, pubkey_pem: str
    ):
        """
        Add a new transaction to the list of pending transactions.
        tx_type: 'vote' (payload {'candidate': 'X'}) or 'file' (payload {'file_hash': '...'})
        signature_hex: signature hex string over canonical JSON bytes of payload
        pubkey_pem: public key (PEM) of the signer
        Returns the index of the block the tx will be added to, or None if invalid.
        """
        # basic validation fields
        if tx_type not in ("vote", "file"):
            return None

        # canonical payload bytes
        try:
            payload_bytes = json.dumps(payload, sort_keys=True).encode("utf-8")
        except Exception:
            return None

        # verify signature
        if not verify_signature(pubkey_pem, payload_bytes, signature_hex):
            return None

        # double vote prevention (demo): if tx is a vote and this pubkey already voted -> reject
        if tx_type == "vote":
            if pubkey_pem in self.voters_voted:
                return None
            # mark it as voted now so repeated tx submissions are blocked
            # NOTE: in real distributed systems this needs stronger logic at block validation time
            self.voters_voted.add(pubkey_pem)

        tx = {
            "type": tx_type,
            "payload": payload,
            "signature": signature_hex,
            "pubkey": pubkey_pem,
            "timestamp": time.time(),
        }
        self.current_transactions.append(tx)
        return self.last_block["index"] + 1

    @staticmethod
    def hash(block: dict) -> str:
        """Create a SHA-256 hash of a block (ordered JSON)"""
        # must ensure keys are sorted
        block_string = json.dumps(block, sort_keys=True).encode("utf-8")
        return hashlib.sha256(block_string).hexdigest()

    @property
    def last_block(self):
        return self.chain[-1]

    def proof_of_work(self, last_proof: int, last_hash: str) -> int:
        """
        Simple PoW:
        find p' such that hash(last_proof, p', last_hash) starts with 4 leading zeros
        """
        proof = 0
        while not self.valid_proof(last_proof, proof, last_hash):
            proof += 1
        return proof

    @staticmethod
    def valid_proof(last_proof: int, proof: int, last_hash: str) -> bool:
        guess = f"{last_proof}{proof}{last_hash}".encode("utf-8")
        guess_hash = hashlib.sha256(guess).hexdigest()
        return guess_hash[:4] == "0000"


# ---------------------------------------------------------------------
# Instantiate a node
# ---------------------------------------------------------------------
node_identifier = str(uuid4()).replace("-", "")
blockchain = Blockchain()


# ---------------------------------------------------------------------
# Flask routes (API + simple UI)
# ---------------------------------------------------------------------
@app.route("/", methods=["GET"])
def index():
    # show chain, pending transactions, and actions (mine)
    return render_template(
        "index.html", chain=blockchain.chain, pending=blockchain.current_transactions
    )


@app.route("/keys/new", methods=["GET"])
def keys_new():
    """Generate a fresh keypair (PEM strings). Use client.py for signing locally instead of pasting private keys."""
    priv, pub = generate_keypair()
    return jsonify({"private_key": priv, "public_key": pub})


@app.route("/transactions/new", methods=["POST"])
def transactions_new():
    """
    Submit a new transaction.
    JSON body must have: type, payload, signature, pubkey
    Example:
    {
      "type": "vote",
      "payload": {"candidate":"Alice"},
      "signature": "<hex>",
      "pubkey": "<pem string>"
    }
    """
    values = request.get_json(force=True)
    required = ("type", "payload", "signature", "pubkey")
    if not all(k in values for k in required):
        return jsonify({"message": "Missing fields"}), 400

    idx = blockchain.new_transaction(
        values["type"], values["payload"], values["signature"], values["pubkey"]
    )
    if idx is None:
        return (
            jsonify(
                {
                    "message": "Transaction invalid or rejected (maybe double vote or bad signature)"
                }
            ),
            400,
        )
    return jsonify({"message": f"Transaction will be added to Block {idx}"}), 201


@app.route("/mine", methods=["GET"])
def mine():
    last_block = blockchain.last_block
    last_proof = last_block["proof"]
    last_hash = blockchain.hash(last_block)
    proof = blockchain.proof_of_work(last_proof, last_hash)

    # reward (demo): add a reward tx (no signature)
    blockchain.current_transactions.append(
        {
            "type": "reward",
            "payload": {"miner": node_identifier},
            "signature": "",
            "pubkey": "",
            "timestamp": time.time(),
        }
    )

    block = blockchain.new_block(proof, last_hash)
    response = {
        "message": "New Block Forged",
        "index": block["index"],
        "transactions": block["transactions"],
        "proof": block["proof"],
        "previous_hash": block["previous_hash"],
    }
    return jsonify(response), 200


@app.route("/chain", methods=["GET"])
def full_chain():
    return jsonify({"chain": blockchain.chain, "length": len(blockchain.chain)}), 200


@app.route("/nodes/register", methods=["POST"])
def register_nodes():
    values = request.get_json(force=True)
    nodes = values.get("nodes")
    if not nodes:
        return jsonify({"message": "Please supply a list of nodes"}), 400
    for node in nodes:
        blockchain.register_node(node)
    return (
        jsonify({"message": "Nodes registered", "total_nodes": list(blockchain.nodes)}),
        201,
    )


@app.route("/nodes/resolve", methods=["GET"])
def nodes_resolve():
    replaced = blockchain.resolve_conflicts()
    if replaced:
        return (
            jsonify(
                {"message": "Our chain was replaced", "new_chain": blockchain.chain}
            ),
            200,
        )
    else:
        return (
            jsonify(
                {"message": "Our chain is authoritative", "chain": blockchain.chain}
            ),
            200,
        )


# simple info route
@app.route("/health", methods=["GET"])
def health():
    return jsonify({"status": "ok", "node_id": node_identifier}), 200


# ---------------------------------------------------------------------
# Run server
# ---------------------------------------------------------------------
if __name__ == "__main__":
    app.run(host="0.0.0.0", port=5000, debug=True)
