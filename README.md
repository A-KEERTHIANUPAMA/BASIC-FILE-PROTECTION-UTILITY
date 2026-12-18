# FILUT -- BASIC-FILE-PROTECTION-UTILITY
A command line program that uses PBKDF2 and Fernet to encrypt a file with it's password. 
--------------------------------------------------------------------------------------------------------------------------------------------------------------------------------
INGREDIENTS:
1. protector.py : The actual program for file encryption and decryption. It has 4 basic commands that the user can input accordingly. They are encrypt, decrypt, verify, and hash.
2. test-files/ : A sample text file, and an image file. These are used to test the effectiveness of the program.
3. cryptography : library to be installed in the terminal that forms the base of the program. 
--------------------------------------------------------------------------------------------------------------------------------------------------------------------------------
<img width="912" height="272" alt="Screenshot 2026-12-19 003907" src="https://github.com/user-attachments/assets/3a6391da-cfae-404d-839c-6a2156de8959" />

--------------------------------------------------------------------------------------------------------------------------------------------------------------------------------
FEATURES:
1. Strong Key derivation : PBKDF2-HMAC-SHA256 with a random 16-byte salt and 600k iterations
2. Authenticated encryption : Fernet encrypts and signs the file, so any changes made could be easily detected
3. Hidden password entry : The password is typed with getpass, so it will not be shown to the user nor will be saved in history
4. No overwriting of existing files
5. Built-in verification : SHA256 hashes are printed before and after, and a verify command checks a file without restoring it
6. Compatibility : Works on any file type
--------------------------------------------------------------------------------------------------------------------------------------------------------------------------------
WORKING:

<img width="580" height="417" alt="image" src="https://github.com/user-attachments/assets/95354c3d-932b-43df-918f-6181bf31f570" />

1. Salting makes the same password produce a different key every time
2. PBKDF2 turns the password into a key, slowly, to make guessing attempts expensive
3. Fernet encrypts the data and adds a tamper-proof seal
4. On a wrong password, Fernet raises InvalidToken, and no other output is given

Limitations:
1. One passsword protects one file and there is no proper key management
2. Large files must be divided into chunks for it to be processed

Does not protect against:
   1. Weak or reused passwords (can be improved using password strength checker :))
   2. Malwares on the computer
   3. The original file left on disk
   4. Leaked metadata
   5. Forgotten Password
------------------------------------------------------------------------------------------------------------------------------------------------------------------------------


