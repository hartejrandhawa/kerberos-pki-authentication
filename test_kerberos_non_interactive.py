import getpass
import json
import pickle
import time
from dataclasses import dataclass, field
from typing import Any, Optional, Tuple

from Crypto.Cipher import AES
from Crypto.Hash import SHA256
from Crypto.Random import get_random_bytes
from kerberos import Client, AuthenticationServer, TicketGrantingServer, FileServer

def test_kerberos(username, password):
    print(f"Testing with Username: {username}")
    client = Client(username, password)
    client.get_file("test.txt")

if __name__ == "__main__":
    print("--- Correct Password ---")
    test_kerberos("user1", "test123")
    print("\n--- Incorrect Password ---")
    test_kerberos("user1", "wrongpassword")
