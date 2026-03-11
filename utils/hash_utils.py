"""
Hash utilities for file integrity verification.
"""
import hashlib


def sha256_file(file):
    """
    Calculate SHA-256 hash of a file.
    
    Args:
        file: File object or path
        
    Returns:
        SHA-256 hash string
    """
    if isinstance(file, str):
        with open(file, 'rb') as f:
            return hashlib.sha256(f.read()).hexdigest()
    else:
        # File-like object (from Streamlit uploader)
        file.seek(0)
        return hashlib.sha256(file.read()).hexdigest()


def md5_file(file):
    """
    Calculate MD5 hash of a file.
    """
    if isinstance(file, str):
        with open(file, 'rb') as f:
            return hashlib.md5(f.read()).hexdigest()
    else:
        file.seek(0)
        return hashlib.md5(file.read()).hexdigest()
