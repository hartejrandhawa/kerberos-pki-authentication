import getpass
import json
import pickle
import time
from dataclasses import dataclass, field
from typing import Any, Optional, Tuple

from Crypto.Cipher import AES
from Crypto.Hash import SHA256
from Crypto.Random import get_random_bytes

REALM_NAME = "@KERBEROS"

AS_TGS_SHARED_KEY = get_random_bytes(32)
TGS_FS_SHARED_KEY = get_random_bytes(32)


def derive_secret_key(username: str, password: str) -> bytes:
    """
    Derives the given user's secret key from the username and password.
    This one-way derivation function uses SHA256 as the hashing algorithm.
    The salt (combined username and realm name) is prepended to the given
    password so that two different encryption keys are generated for users
    with the same password.
    """

    # Generate the salt by combining username and realm
    salt = username + REALM_NAME
    
    # Create the hash object and hash the salted password
    hash_obj = SHA256.new(data=salt.encode() + password.encode())
    
    return hash_obj.digest()


def encrypt(key: bytes, data: Any) -> bytes:
    """Encrypts the given data using AES."""

    plain_text = pickle.dumps(data)
    
    # Create the AES cipher object in EAX mode 
    cipher = AES.new(key, AES.MODE_EAX)
    
    # Encrypt the data and generate the MAC tag for integrity
    cipher_text, tag = cipher.encrypt_and_digest(plain_text)
    
    return cipher.nonce + tag + cipher_text


def decrypt(key: bytes, data: bytes) -> Any:
    """Decrypts the given message using AES."""
    
    if len(data) < 32:
        return None
        
    # Extract the encryption components
    nonce = data[:16]
    tag = data[16:32]
    cipher_text = data[32:]
    
    # Initialize the cipher with the extracted nonce
    cipher = AES.new(key, AES.MODE_EAX, nonce=nonce)
    
    try:
        #Decrypt and verify the MAC tag in one step
        plain_text = cipher.decrypt_and_verify(cipher_text, tag)
        
        # Deserialize the bytes back into the original Python object
        return pickle.loads(plain_text)
    except (ValueError, KeyError, pickle.UnpicklingError) as e:
        # If verification fails or decryption error occurs, return None
        return None


class AuthenticationServer:
    """The authentication server in Kerberos."""

    def __init__(self) -> None:
        with open("users.json", "rb") as file:
            self.users = {k: bytes.fromhex(v) for k, v in json.load(file).items()}

    def request_authentication(self, username: str) -> Optional[Tuple[bytes, bytes]]:
        """Requests authentication for the given user from the authentication server."""

        # Check if the user exists in our database
        if username not in self.users:
            return None

        # Get the secret key of the user (shared between Client and AS)
        client_secret_key = self.users[username]
        
        # Message 1: client/TGS session key encrypted using client secret key
        session_key_c_tgs = get_random_bytes(32)
        msg1 = encrypt(client_secret_key, session_key_c_tgs)
        
        # Message 2: TGT encrypted using shared key between AS and TGS
        tgt = Ticket(username, session_key_c_tgs)
        msg2 = encrypt(AS_TGS_SHARED_KEY, tgt)
        
        return msg1, msg2


class TicketGrantingServer:
    """The ticket-granting server in Kerberos."""

    def request_authorization(
        self,
        tgt_encrypted: bytes,
        authenticator_encrypted: bytes,
    ) -> Optional[Tuple[bytes, bytes]]:
        """Requests service authorization from the TGS using a TGT and Authenticator."""

        # Decrypt the TGT using the key shared between AS and TGS
        tgt = decrypt(AS_TGS_SHARED_KEY, tgt_encrypted)
        if tgt is None or not isinstance(tgt, Ticket):
            return None
            
        # Decrypt the Authenticator using the session key found inside the TGT
        authenticator = decrypt(tgt.session_key, authenticator_encrypted)
        if authenticator is None or not isinstance(authenticator, Authenticator):
            return None
            
        # Verify the identity of the client
        if authenticator.username != tgt.username:
            return None
            
        session_key_c_fs = get_random_bytes(32)
        
        # Mclient/FS session key encrypted using client/TGS session key
        msg5 = encrypt(tgt.session_key, session_key_c_fs)
        
        # Message 6: service ticket encrypted using shared key between TGS and FS
        service_ticket = Ticket(tgt.username, session_key_c_fs)
        msg6 = encrypt(TGS_FS_SHARED_KEY, service_ticket)
        
        return msg5, msg6


class FileServer:
    """The file server in Kerberos."""

    def request_file(
        self,
        filename: str,
        ticket_encrypted: bytes,
        authenticator_encrypted: bytes,
    ) -> Optional[bytes]:
        """Requests the given file from the file server by using the given service ticket and authenticator as authorization."""

        # Decrypt the Service Ticket using the key shared between TGS and FS
        ticket = decrypt(TGS_FS_SHARED_KEY, ticket_encrypted)
        if ticket is None or not isinstance(ticket, Ticket):
            return None
            
        # SDecrypt the Authenticator using the session key from the ticket
        authenticator = decrypt(ticket.session_key, authenticator_encrypted)
        if authenticator is None or not isinstance(authenticator, Authenticator):
            return None
            
        # Verify identity
        if authenticator.username != ticket.username:
            return None
            
        # Attempt to read the requested file
        try:
            with open(filename, "r") as f:
                file_data = f.read()
        except FileNotFoundError:
            return None
            
        # Message 9: the file request response encrypted using the client/FS session key
        response = FileResponse(file_data, time.time())
        return encrypt(ticket.session_key, response)


class Client:
    """The client in Kerberos."""

    def __init__(self, username: str, password: str) -> None:
        self.username = username
        self.secret_key = derive_secret_key(username, password)

    @classmethod
    def from_terminal(cls):
        """Creates a client object using user input from the terminal."""

        username = input("Username: ")
        password = getpass.getpass("Password: ")
        return cls(username, password)

    def get_file(self, filename: str):
        """Gets the given file from the file server."""

        as_server = AuthenticationServer()
        tgs_server = TicketGrantingServer()
        fs_server = FileServer()

        # Authentication with AS
        print(f"DEBUG: Authenticating with AS for {self.username}...")
        auth_resp = as_server.request_authentication(self.username)
        if auth_resp is None:
            print("Authentication failed: User not found in AS database.")
            return

        msg1, msg2 = auth_resp
        # Decrypt msg1 to get our session key for TGS
        session_key_c_tgs = decrypt(self.secret_key, msg1)
        if session_key_c_tgs is None:
            print("Failed to decrypt client/TGS session key.")
            return

        # Authorization with TGS & Create our Authenticator
        authenticator_tgs = Authenticator(self.username)
        msg4 = encrypt(session_key_c_tgs, authenticator_tgs)
        
        print("DEBUG: Requesting service authorization from TGS...")
        authz_resp = tgs_server.request_authorization(msg2, msg4)
        if authz_resp is None:
            print("Authorization failed with TGS.")
            return
            
        msg5, msg6 = authz_resp
        # Decrypt msg5 to get our session key for the File Server
        session_key_c_fs = decrypt(session_key_c_tgs, msg5)
        if session_key_c_fs is None:
            print("Failed to decrypt client/FS session key.")
            return

        # Request file from FS
        # msg6 is our service ticket, passed as Message 7
        authenticator_fs = Authenticator(self.username)
        msg8 = encrypt(session_key_c_fs, authenticator_fs)
        
        print(f"DEBUG: Requesting {filename} from File Server...")
        file_encrypted = fs_server.request_file(filename, msg6, msg8)
        if file_encrypted is None:
            print(f"Failed to retrieve {filename} from FS.")
            return
            
        # Decrypt the final file response
        file_resp = decrypt(session_key_c_fs, file_encrypted)
        if file_resp is None or not isinstance(file_resp, FileResponse):
            print("Failed to decrypt file response.")
            return
            
        print(f"Retrieved {filename} from FS:")
        print(file_resp.data)


@dataclass(frozen=True)
class Ticket:
    """A ticket that acts as both a ticket-granting ticket (TGT) and a service ticket."""

    username: str
    session_key: bytes
    validity: float = field(init=False, default_factory=lambda: time.time() + 3600)


@dataclass(frozen=True)
class Authenticator:
    """An authenticator used by the client to confirm their identity with the various servers."""

    username: str
    timestamp: float = field(init=False, default_factory=time.time)


@dataclass(frozen=True)
class FileResponse:
    """A response to a file request that contains the file's data and a timestamp to confirm the file server's identity."""

    data: str
    timestamp: float


if __name__ == "__main__":
    client = Client.from_terminal()
    client.get_file("test.txt")
