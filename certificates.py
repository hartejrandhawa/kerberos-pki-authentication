from __future__ import annotations

import base64
import dataclasses
import json
import os
import time
import uuid
from dataclasses import dataclass
from enum import Enum
from typing import Any

from Crypto.Hash import SHA256
from Crypto.PublicKey import RSA
from Crypto.Signature import pss

CertDict = dict[str, Any]


class VerificationResult(Enum):
    """
    Result codes for certificate verification.

    These codes provide stable, machine-readable reasons for verification
    outcomes, well-suited for error handling.
    """

    OK = "ok"
    """Certificate is valid."""

    NOT_YET_VALID = "not_yet_valid"
    """Current time is before the certificate's not_before timestamp."""

    EXPIRED = "expired"
    """Current time is after the certificate's not_after timestamp."""

    SUBJECT_MISMATCH = "subject_mismatch"
    """Certificate subject does not match the expected subject."""

    ISSUER_MISMATCH = "issuer_mismatch"
    """Certificate issuer does not match the expected issuer."""

    INVALID_CA_KEY = "invalid_ca_key"
    """The provided CA public key PEM is invalid or malformed."""

    MISSING_SIGNATURE = "missing_signature"
    """Certificate has no signature (signature_b64 is empty)."""

    INVALID_SIGNATURE_ENCODING = "invalid_signature_encoding"
    """Signature base64 encoding is malformed."""

    INVALID_SIGNATURE = "invalid_signature"
    """Cryptographic signature verification failed."""

    INVALID_SUBJECT_KEY = "invalid_subject_key"
    """Subject's public key in the certificate is invalid."""

    MALFORMED_CERTIFICATE = "malformed_certificate"
    """Certificate structure is invalid (missing fields, wrong types)."""


def canonical_json_bytes(data: dict) -> bytes:
    """
    Serializes a dictionary to canonical JSON bytes.

    Canonical JSON requirements:
      - Keys sorted alphabetically
      - No whitespace (compact separators)
      - UTF-8 encoded
    """
    # Using sort_keys=True and compact separators
    json_str = json.dumps(data, sort_keys=True, separators=(",", ":"))
    return json_str.encode("utf-8")


def load_public_key(pem: str) -> RSA.RsaKey:
    """
    Loads an RSA public key from the PEM string.
    """
    try:
        return RSA.import_key(pem)
    except (ValueError, IndexError, TypeError) as e:
        raise ValueError(f"Failed to load RSA public key: {e}")


def load_private_key(pem: str) -> RSA.RsaKey:
    """
    Loads an RSA private key from the PEM string.
    """
    try:
        return RSA.import_key(pem)
    except (ValueError, IndexError, TypeError) as e:
        raise ValueError(f"Failed to load RSA private key: {e}")


def generate_rsa_keypair_pem(key_size: int = 2048) -> tuple[str, str]:
    """
    Generates an RSA keypair and returns them as PEM strings.
    """
    # Generate the key
    key = RSA.generate(key_size)
    
    # Export as PEM strings
    private_key_pem = key.export_key("PEM").decode("utf-8")
    public_key_pem = key.publickey().export_key("PEM").decode("utf-8")
    
    return private_key_pem, public_key_pem


@dataclass(frozen=True)
class Certificate:
    """
    X.509-like certificate structure for binding identity to public key.

    This is a simplified certificate model containing only essential fields:
      - serial: Unique identifier (UUID4 string)
      - issuer: Name of the CA that issued this certificate
      - subject: Name of the entity this certificate belongs to
      - not_before: Unix timestamp when certificate becomes valid
      - not_after: Unix timestamp when certificate expires
      - subject_public_key_pem: The subject's public key in PEM format
      - signature_b64: Base64-encoded RSA-PSS signature over TBS data
    """

    serial: str
    issuer: str
    subject: str
    not_before: int
    not_after: int
    subject_public_key_pem: str
    signature_b64: str = ""

    def tbs_dict(self) -> CertDict:
        """
        Returns the to-be-signed (TBS) portion of the certificate as a dictionary.

        This includes all fields except the signature itself.
        """
        # Convert the dataclass to a dictionary
        d = dataclasses.asdict(self)

        # Remove the signature field as it's not part of the TBS data
        d.pop("signature_b64")
        return d

    def tbs_bytes(self) -> bytes:
        """
        Returns canonical JSON bytes of the TBS data for signing/verification.
        """
        # Pass the TBS dictionary to the canonical serializer
        return canonical_json_bytes(self.tbs_dict())

    def to_dict(self) -> CertDict:
        """
        Serializes the complete certificate to a dictionary.
        """
        return dataclasses.asdict(self)

    @classmethod
    def from_dict(cls, d: CertDict) -> Certificate:
        """
        Deserializes a certificate from a dictionary.
        """
        try:
            return cls(**d)
        except (TypeError, KeyError) as e:
            raise TypeError(f"Invalid dictionary structure for certificate: {e}")

    def to_file(self, path: str) -> None:
        """
        Saves the certificate to a JSON file.
        """
        # Write the dictionary representation to a file
        with open(path, "w") as f:
            json.dump(self.to_dict(), f)

    @classmethod
    def from_file(cls, path: str) -> Certificate:
        """
        Loads a certificate from a JSON file.
        """
        # Load JSON and convert back to Certificate object
        with open(path, "r") as f:
            data = json.load(f)
        return cls.from_dict(data)

    def summary(self) -> str:
        """
        Returns a human-readable summary of the certificate.

        Returns:
            Multi-line string summarizing certificate fields.
        """

        # Extract key info: type, size, and fingerprint
        try:
            key = RSA.import_key(self.subject_public_key_pem)
            fingerprint = SHA256.new(self.subject_public_key_pem.encode()).hexdigest()[
                :16
            ]
            key_display = f"RSA-{key.size_in_bits()} (SHA256:{fingerprint}...)"
        except Exception:
            key_display = "(invalid)"

        sig_display = (
            f"{self.signature_b64[:32]}..." if self.signature_b64 else "(none)"
        )
        return (
            f"Certificate:\n"
            f"  Serial:     {self.serial}\n"
            f"  Issuer:     {self.issuer}\n"
            f"  Subject:    {self.subject}\n"
            f"  Not Before: {self.not_before}\n"
            f"  Not After:  {self.not_after}\n"
            f"  Public Key: {key_display}\n"
            f"  Signature:  {sig_display}"
        )


class CertificateAuthority:
    """
    Root Certificate Authority for issuing and signing certificates.

    The CA holds a private RSA key used to sign certificates. The corresponding
    public key serves as the trust anchor for certificate verification.

    Attributes:
        name: The CA's distinguished name (used as issuer in certificates).
    """

    def __init__(self, name: str = "RootCA", key_size: int = 2048) -> None:
        """
        Initializes the Certificate Authority with a new RSA keypair.

        Args:
            name: The CA's name (will appear as issuer in certificates).
            key_size: RSA key size in bits (default 2048).
        """
        self._name = name
        # Generate the CA's private key
        self._private_key = RSA.generate(key_size)
        self._issued_serials: set[str] = set()

    @property
    def name(self) -> str:
        """The CA's distinguished name (used as issuer in certificates)."""

        return self._name

    def export_public_key_pem(self) -> str:
        """
        Exports the CA's public key in PEM format.

        This public key is the trust anchor. Anyone who wants to verify
        certificates issued by this CA needs this key.

        Returns:
            PEM-encoded public key string.
        """

        return self._private_key.publickey().export_key("PEM").decode("utf-8")

    def issue_certificate(
        self,
        subject: str,
        subject_public_key_pem: str,
        validity_seconds: int = 3600,
        *,
        now: int | None = None,
    ) -> Certificate:
        """
        Issues a new signed certificate.
        Validates inputs and signs the TBS data using RSA-PSS.
        """
        if not subject:
            raise ValueError("Subject cannot be empty")
        
        try:
            RSA.import_key(subject_public_key_pem)
        except Exception:
            raise ValueError("Invalid subject public key")

        # Set the timestamps
        effective_now = int(now if now is not None else time.time())
        not_before = effective_now
        not_after = effective_now + validity_seconds
        
        # Generate a unique serial number
        serial = str(uuid.uuid4())
        
        # Create the certificate instance
        cert = Certificate(
            serial=serial,
            issuer=self._name,
            subject=subject,
            not_before=not_before,
            not_after=not_after,
            subject_public_key_pem=subject_public_key_pem,
        )
        
        # Sign the TBS bytes

        tbs_bytes = cert.tbs_bytes()
        hash_obj = SHA256.new(tbs_bytes)
        signer = pss.new(self._private_key)
        signature = signer.sign(hash_obj)
        
        signature_b64 = base64.b64encode(signature).decode("utf-8")
        
        # Return a new certificate with the signature included
        return dataclasses.replace(cert, signature_b64=signature_b64)


def verify_certificate(
    cert: Certificate,
    ca_public_key_pem: str,
    *,
    now: int | None = None,
    expected_subject: str | None = None,
    expected_issuer: str | None = None,
) -> tuple[bool, VerificationResult]:
    """
    Verifies a certificate against a CA's public key.
    """

    if cert.not_before > cert.not_after:
        return False, VerificationResult.MALFORMED_CERTIFICATE
        
    if not cert.signature_b64:
        return False, VerificationResult.MISSING_SIGNATURE
        
    effective_now = int(now if now is not None else time.time())
    if effective_now < cert.not_before:
        # early
        return False, VerificationResult.NOT_YET_VALID
    if effective_now > cert.not_after:
        # late
        return False, VerificationResult.EXPIRED
        
    #  Subject match
    if expected_subject and cert.subject != expected_subject:
        return False, VerificationResult.SUBJECT_MISMATCH
        
    if expected_issuer and cert.issuer != expected_issuer:
        return False, VerificationResult.ISSUER_MISMATCH
        
    try:
        ca_key = RSA.import_key(ca_public_key_pem)
    except Exception:
        return False, VerificationResult.INVALID_CA_KEY
        
    try:
        RSA.import_key(cert.subject_public_key_pem)
    except Exception:
        return False, VerificationResult.INVALID_SUBJECT_KEY

    try:
        signature = base64.b64decode(cert.signature_b64)
    except Exception:
        return False, VerificationResult.INVALID_SIGNATURE_ENCODING
        
    # Verify the signature against the TBS data
    tbs_bytes = cert.tbs_bytes()
    hash_obj = SHA256.new(tbs_bytes)
    verifier = pss.new(ca_key)
    
    try:
        verifier.verify(hash_obj, signature)
    except (ValueError, TypeError):
        return False, VerificationResult.INVALID_SIGNATURE
        
    return True, VerificationResult.OK


if __name__ == "__main__":
    CERT_FILE = "test_cert.json"
    TEST_TIME = 1_000_000  # Fixed time for deterministic tests

    def print_pass_fail(name: str, passed: bool) -> None:
        """Print a test result with PASS/FAIL status."""

        status = "PASS" if passed else "FAIL"
        print(f"  {name:<28} {status}")

    # Setup
    ca = CertificateAuthority("TestCA")
    ca_pub_pem = ca.export_public_key_pem()
    _, subject_pub_pem = generate_rsa_keypair_pem()

    cert = ca.issue_certificate(
        "TestSubject", subject_pub_pem, validity_seconds=3600, now=TEST_TIME
    )

    print(cert.summary())
    print()

    # Verification Result Tests
    print("Verification Result Codes:")

    valid, result = verify_certificate(cert, ca_pub_pem, now=TEST_TIME + 1000)
    print_pass_fail("OK", valid and result == VerificationResult.OK)

    valid, result = verify_certificate(cert, ca_pub_pem, now=TEST_TIME - 1)
    print_pass_fail("NOT_YET_VALID", result == VerificationResult.NOT_YET_VALID)

    valid, result = verify_certificate(cert, ca_pub_pem, now=TEST_TIME + 9999999)
    print_pass_fail("EXPIRED", result == VerificationResult.EXPIRED)

    valid, result = verify_certificate(
        cert, ca_pub_pem, now=TEST_TIME + 1000, expected_subject="WrongSubject"
    )
    print_pass_fail("SUBJECT_MISMATCH", result == VerificationResult.SUBJECT_MISMATCH)

    valid, result = verify_certificate(
        cert, ca_pub_pem, now=TEST_TIME + 1000, expected_issuer="WrongIssuer"
    )
    print_pass_fail("ISSUER_MISMATCH", result == VerificationResult.ISSUER_MISMATCH)

    valid, result = verify_certificate(cert, "not a valid pem", now=TEST_TIME + 1000)
    print_pass_fail("INVALID_CA_KEY", result == VerificationResult.INVALID_CA_KEY)

    unsigned_cert = dataclasses.replace(cert, signature_b64="")
    valid, result = verify_certificate(unsigned_cert, ca_pub_pem, now=TEST_TIME + 1000)
    print_pass_fail("MISSING_SIGNATURE", result == VerificationResult.MISSING_SIGNATURE)

    bad_sig_cert = dataclasses.replace(cert, signature_b64="not valid base64!!!")
    valid, result = verify_certificate(bad_sig_cert, ca_pub_pem, now=TEST_TIME + 1000)
    print_pass_fail(
        "INVALID_SIGNATURE_ENCODING",
        result == VerificationResult.INVALID_SIGNATURE_ENCODING,
    )

    tampered_cert = dataclasses.replace(cert, subject="TAMPERED")
    valid, result = verify_certificate(tampered_cert, ca_pub_pem, now=TEST_TIME + 1000)
    print_pass_fail("INVALID_SIGNATURE", result == VerificationResult.INVALID_SIGNATURE)

    bad_key_cert = dataclasses.replace(cert, subject_public_key_pem="not a valid pem")
    valid, result = verify_certificate(bad_key_cert, ca_pub_pem, now=TEST_TIME + 1000)
    print_pass_fail(
        "INVALID_SUBJECT_KEY", result == VerificationResult.INVALID_SUBJECT_KEY
    )

    malformed_cert = Certificate(
        serial="test",
        issuer="TestCA",
        subject="TestSubject",
        not_before=1000,
        not_after=500,
        subject_public_key_pem=subject_pub_pem,
        signature_b64="dGVzdA==",
    )
    valid, result = verify_certificate(malformed_cert, ca_pub_pem, now=750)
    print_pass_fail(
        "MALFORMED_CERTIFICATE", result == VerificationResult.MALFORMED_CERTIFICATE
    )

    # Serialization Tests
    print("\nSerialization:")

    cert_dict = cert.to_dict()
    cert_restored = Certificate.from_dict(cert_dict)
    valid, result = verify_certificate(cert_restored, ca_pub_pem, now=TEST_TIME + 1000)
    print_pass_fail("Dict Round-trip Valid", valid and result == VerificationResult.OK)

    cert.to_file(CERT_FILE)
    cert_from_file = Certificate.from_file(CERT_FILE)
    valid, result = verify_certificate(cert_from_file, ca_pub_pem, now=TEST_TIME + 1000)
    print_pass_fail("File Round-trip Valid", valid and result == VerificationResult.OK)
    os.remove(CERT_FILE)

    tbs1 = cert.tbs_bytes()
    tbs2 = cert_restored.tbs_bytes()
    print_pass_fail("TBS Bytes Deterministic", tbs1 == tbs2)

    # Attack Scenarios
    print("\nAttack Scenarios:")

    # Attack 1: Attacker modifies certificate content (e.g., swaps in their public key)
    _, attacker_pub_pem = generate_rsa_keypair_pem()
    key_swapped_cert = dataclasses.replace(
        cert, subject_public_key_pem=attacker_pub_pem
    )
    valid, result = verify_certificate(
        key_swapped_cert, ca_pub_pem, now=TEST_TIME + 1000
    )
    print_pass_fail(
        "Tampered Public Key", result == VerificationResult.INVALID_SIGNATURE
    )

    # Attack 2: Attacker creates fake cert signed with attacker's key, claims trusted CA
    attacker_ca = CertificateAuthority("AttackerCA")
    fake_cert = attacker_ca.issue_certificate(
        "TestSubject", attacker_pub_pem, validity_seconds=3600, now=TEST_TIME
    )

    # Attacker claims this was issued by "TestCA" (the real CA)
    fake_cert_wrong_issuer = dataclasses.replace(fake_cert, issuer="TestCA")
    valid, result = verify_certificate(
        fake_cert_wrong_issuer, ca_pub_pem, now=TEST_TIME + 1000
    )
    print_pass_fail("Fake CA Signature", result == VerificationResult.INVALID_SIGNATURE)

    # Attack 3: Attacker substitutes their own valid cert when asked for victim's cert
    attacker_cert = ca.issue_certificate(
        "Attacker", attacker_pub_pem, validity_seconds=3600, now=TEST_TIME
    )
    valid, result = verify_certificate(
        attacker_cert, ca_pub_pem, now=TEST_TIME + 1000, expected_subject="TestSubject"
    )
    print_pass_fail(
        "Certificate Substitution", result == VerificationResult.SUBJECT_MISMATCH
    )

    # Boundary Conditions
    print("\nBoundary Conditions:")

    # Valid at exact not_before time (edge case: should be valid)
    valid, result = verify_certificate(cert, ca_pub_pem, now=TEST_TIME)
    print_pass_fail("Valid at Not Before", valid and result == VerificationResult.OK)

    # Valid at exact not_after time (edge case: should be valid)
    valid, result = verify_certificate(cert, ca_pub_pem, now=TEST_TIME + 3600)
    print_pass_fail("Valid at Not After", valid and result == VerificationResult.OK)

    # One second after not_after (should be expired)
    valid, result = verify_certificate(cert, ca_pub_pem, now=TEST_TIME + 3601)
    print_pass_fail("Expired at Not After+1", result == VerificationResult.EXPIRED)

    # CA Behavior
    print("\nCA Behavior:")

    # CA rejects empty subject
    try:
        ca.issue_certificate("", subject_pub_pem, validity_seconds=3600)
        print_pass_fail("Rejects Empty Subject", False)
    except ValueError:
        print_pass_fail("Rejects Empty Subject", True)

    # CA rejects invalid public key
    try:
        ca.issue_certificate("Test", "not a valid key", validity_seconds=3600)
        print_pass_fail("Rejects Invalid Key", False)
    except ValueError:
        print_pass_fail("Rejects Invalid Key", True)

    # Serial numbers are unique
    cert2 = ca.issue_certificate(
        "Subject2", subject_pub_pem, validity_seconds=3600, now=TEST_TIME
    )
    print_pass_fail("Unique Serial Numbers", cert.serial != cert2.serial)
