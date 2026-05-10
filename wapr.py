#!/bin/python

import base64
import getpass
import hashlib
import json
import os
import requests
import subprocess
import sys
import tempfile

def unpack(data, pat):
	ret = []

	while len(pat) > 0:
		if pat == "$":
			if len(data) > 0:
				raise "pattern match failed, too much data"

			break

		ch = pat[0];
		pat = pat[1:]
		i = 0
		while i < len(pat) and pat[i].isdigit():
			i += 1

		num = int(pat[:i])
		pat = pat[i:]

		if ch == "b":
			if len(data) < num:
				raise "pattern match failed"

			ret.append(data[:num])
			data = data[num:]
		else:
			raise "invalid pattern"

	return ret

def kdf(key, mem, cnt):
	for i in range(cnt):
		arr = [None]*mem
		for k in range(mem):
			arr[k] = hashlib.sha3_256(key).digest()
			key = bytes(x ^ y for x, y in zip(arr[k], key))

		key = hashlib.sha3_256(b"".join(reversed(arr))).digest()
	
	return key

def wapr_tok(user, pw):
	r = requests.post(serv + "/!api/auth/token", data=bytes([len(user)])+user)
	resp = unpack(r.content, "b16b16$")
	salt = resp[0]
	tok = resp[1]

	key = kdf(hashlib.sha3_256(salt + pw).digest(), 2*1024, 16)

	with tempfile.NamedTemporaryFile() as pem:
		pem.write(b"-----BEGIN PRIVATE KEY-----\n");
		pem.write(base64.b64encode(bytes.fromhex("302e020100300506032b657004220420") + key) + b"\n")
		pem.write(b"-----END PRIVATE KEY-----\n");
		pem.flush()

		proc = subprocess.run(["openssl", "dgst", "-sign", pem.name], input=tok, capture_output=True, check=True)
		sig = proc.stdout;

		web_post("/!api/auth/login", tok + bytes([len(user)]) + user + sig)
	
		return tok

def mk_u32(val):
	return val.to_bytes(4, byteorder="little", signed=False)

def web_post(url, body):
	req = requests.post(serv + url, data=body)
	if req.status_code < 200 or req.status_code >= 300:
		print("request failed (" + str(req.status_code) + "): " + str(req.content))
		raise "request failed"

	return req.content

serv = "https://waputer.app"
user = None
pw = None

i = 1
deploy = []

def iter(obj, deploy):
	for key in obj:
		val = obj[key]
		if isinstance(val, str):
			if val.startswith("text:"):
				data = val[5:].encode("utf-8")
				obj[key] = "#" + hashlib.sha3_256(data).digest().hex()
				deploy.append(b"f" + mk_u32(len(data)) + data)
				pass
			else:
				raise "uh-oh"
		elif isinstance(val, dict):
			iter(val, deploy)
		else:
			raise "uh-oh"

while i < len(sys.argv):
	if sys.argv[i] == "-u" or sys.argv[i] == "--user":
		i += 1
		if i == len(sys.argv):
			raise "missing user"

		user = sys.argv[i].encode("utf-8")
		i += 1
	elif sys.argv[i] == "-P" or sys.argv[i] == "--pass":
		i += 1
		if i == len(sys.argv):
			raise "missing password"

		pw = sys.argv[i].encode("utf-8")
		i += 1
	elif sys.argv[i] == "-S" or sys.argv[i] == "--server":
		i += 1
		if i == len(sys.argv):
			raise "missing server"

		serv = sys.argv[i]
		i += 1
	elif sys.argv[i] == "-c" or sys.argv[i] == "--config":
		i += 1
		if i == len(sys.argv):
			raise "missing configuration"

		split = sys.argv[i].split(":", 1)

		with open(split[1], "rb") as file:
			data = file.read()
			obj = json.loads(data)
			if "fs" in obj:
				iter(obj["fs"], deploy)

			data = json.dumps(obj).encode("utf-8")
			name = split[0].encode("utf-8")
			deploy.append(b"c" + bytes([len(name)]) + name + mk_u32(len(data)) + data)

		i += 1
	else:
		raise "unknown argument '" + sys.argv[i] + "'"

if user is None:
	user = input("username: ").encode("utf-8")

if pw is None:
	pw = getpass.getpass("password: ").encode("utf-8")

tok = None
try:
	raise "stub"
	# we'll add this back in later
	#with open(os.environ["HOME"] + "/.cache/wapr.token", "rb") as file:
	#	tok = bytes.fromhex(file.read())
	#	if len(tok) != 16:
	#		raise "invalid token"
except:
	tok = wapr_tok(user, pw)
	with open(os.environ["HOME"] + "/.cache/wapr.token", "w") as file:
		file.write(tok.hex())

body = tok + mk_u32(len(deploy)) + b"".join(deploy)
web_post("/!api/deploy", body)
