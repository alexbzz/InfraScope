from fastapi import HTTPException, UploadFile

_CHUNK = 1024 * 1024


async def read_limited(file: UploadFile, max_bytes: int) -> bytes:
    """Lit un fichier téléversé sans dépasser max_bytes (413 au-delà)."""
    buf = bytearray()
    while chunk := await file.read(_CHUNK):
        buf += chunk
        if len(buf) > max_bytes:
            raise HTTPException(413, f"fichier trop volumineux (limite {max_bytes // _CHUNK} Mo)")
    return bytes(buf)
