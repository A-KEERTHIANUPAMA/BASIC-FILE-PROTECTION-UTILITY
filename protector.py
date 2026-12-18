import argparse
import base64
import getpass
import hashlib
import os
import sys
from pathlib import Path
## using fernet and invalidtoken concepts for file protection-- hash and encrypt
from cryptography.fernet import Fernet, InvalidToken
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC

SALT_SIZE = 16
ITERATIONS = 600000
MIN_PASS_LGT = 12

##making the key using the given user password and random salt -- pass based derived key
def make_key(password, salt):
    ###sha256 is for hashing the file and the result is 32 byte key
    kdf = PBKDF2HMAC (algorithm = hashes.SHA256(), length = 32, salt = salt, iterations = ITERATIONS)
    return base64.urlsafe_b64encode(kdf.derive(password.encode()))


def file_to_save(path, data):
    with open(path, "xb") as f:
        f.write(data)

##read the key and then this will hash it and return the text
def sha256_of(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()

def encrypt_file(path, password):
    path = Path(path)
    #randomized salt
    salt = os.urandom(SALT_SIZE)
    ##key and encryption
    token = Fernet(make_key(password, salt)).encrypt(path.read_bytes())
    ##the new file will end with an .enc to denote that its encrypted
    output = path.with_name(path.name + ".enc")
    file_to_save(output, salt + token)
    return output

###read the .enc file in memory
def unlock(path, password):
    data = Path(path).read_bytes()
    salt, token = data[:SALT_SIZE], data[SALT_SIZE:]
    ##must rebuild the key for decryption
    return Fernet(make_key(password, salt)).decrypt(token)

def decrypt_file(path, password):
    ##treat the name as path
    path = Path(path)
    plain = unlock(path, password)
    ###the .enc input by the user , after the process will be output without the .enc extension and with the restored_ prefix for ease
    output = path.with_name("restored_" + path.name.removesuffix(".enc"))
    file_to_save(output, plain)
    return output

def main():
    parser = argparse.ArgumentParser(description="Protect a file with a password")
    ###action to be picked
    parser.add_argument("command", choices = ["encrypt", "decrypt", "verify", "hash"])
    #the file input for the action
    parser.add_argument("file")
    args = parser.parse_args()


    try:
        ###is hash i spicked
        if args.command == "hash":
            print(sha256_of(args.file))
            return
        ##if hash but no file
        if not Path(args.file).is_file():
            sys.exit("ErROr -- File not found")
        password = getpass.getpass("Enter Password: ")

        if args.command == "encrypt":
            if len(password) < MIN_PASS_LGT:
                sys.exit(f"Use at least {MIN_PASS_LGT} number of characters ")
            if password != getpass.getpass("Type it again:"):
                sys.exit("The passwords do not match")
            print("Original SHA256 hash is --> ", sha256_of(args.file))
            print("Created: ", encrypt_file(args.file, password))

        elif args.command == "decrypt":
            output = decrypt_file(args.file, password)
            print("created: ", output)
            print("Restored SHA256: ", sha256_of(output))

        else:
            unlock(args.file, password)
            print("THE PASSWORD GIVEN IS CORRECT AND THE FILE IS UNCHANGED :0")


    except InvalidToken:
        sys.exit("WRONG PASSWORD / THE FILE HAS BEEN CORRUPTED / NO FILE CREATED IN THE NAME")
    except FileExistsError:
        sys.exit("THE OUTPUT ALREADY EXISTS. YOU CAN EITHER MOVE IT OR RENAME IT")
    except FileNotFoundError:
        sys.exit("FILE NOT FOUND")

if __name__ == "__main__":
    main()




    



