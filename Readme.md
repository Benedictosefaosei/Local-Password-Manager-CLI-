Setup

=> mkdir pwmanager_test
=> cd pwmanager_test
=> python -m venv .venv
=> source .venv/bin/activate

=> pip install cryptography

Basic functional test (happy path)
Create a vault

=> python password_manager.py --vault myvault.json init

You should see:

A new file: myvault.json

=> python password_manager.py --vault myvault.json add github --username yourname

List entries

=> python password_manager.py --vault myvault.json list

Get the entry

=> python password_manager.py --vault myvault.json get github

Remove the entry

=> python password_manager.py --vault myvault.json remove github

Confirm it’s gone

=> python password_manager.py --vault myvault.json list

Wrong-password test (integrity check)

=> python password_manager.py --vault myvault.json list

Enter the wrong master password.

Expected:

An error like:
Incorrect master password or vault has been tampered with.

Tamper test (file integrity)

Open the vault:
cat myvault.json

Manually change one character inside:

ciphertext_b64
(or nonce_b64)

Save the file, then run:

python password_manager.py --vault myvault.json list

Master password rotation test
=> python password_manager.py --vault myvault.json change-master

Enter old master, then new master twice.

Then verify:

=> python password_manager.py --vault myvault.json list

Minimal demo script you can record

Run these in order:

=> python password_manager.py --vault demo.json init
=> python password_manager.py --vault demo.json add email --username gideon
=> python password_manager.py --vault demo.json add bank --username gideon
=> python password_manager.py --vault demo.json list
=> python password_manager.py --vault demo.json get bank
=> python password_manager.py --vault demo.json remove email
=> python password_manager.py --vault demo.json list

Then do:

=> python password_manager.py --vault demo.json list

and intentionally enter a wrong master password.
