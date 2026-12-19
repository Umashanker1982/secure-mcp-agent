"""Creates an RSA key pair for signing client tokens (keys/ is git-ignored).
In production the private key lives in the identity provider / secrets manager, never with the client app."""
from pathlib import Path
from fastmcp.server.auth.providers.jwt import RSAKeyPair
kp = RSAKeyPair.generate()
d = Path(__file__).resolve().parent.parent / "keys"; d.mkdir(exist_ok=True)
(d / "private.pem").write_text(kp.private_key.get_secret_value())
(d / "public.pem").write_text(kp.public_key)
print("wrote keys/private.pem and keys/public.pem")
