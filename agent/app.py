from contextlib import closing
import hashlib
import hmac
import logging
import sqlite3

logger = logging.getLogger(__name__)

# Usado quando o usuário não existe para manter o tempo de resposta uniforme
_DUMMY_SALT_HEX = "00" * 16
_DUMMY_HASH_HEX = "00" * 32


def verificar_senha(senha_digitada: str, salt_hex: str, hash_armazenado_hex: str) -> bool:
    """Compara a senha digitada com o hash scrypt armazenado usando tempo constante."""
    if not isinstance(senha_digitada, str) or not salt_hex or not hash_armazenado_hex:
        return False

    try:
        salt = bytes.fromhex(salt_hex)
        hash_armazenado = bytes.fromhex(hash_armazenado_hex)
        if not salt or not hash_armazenado:
            return False

        hash_calculado = hashlib.scrypt(
            senha_digitada.encode("utf-8"),
            salt=salt,
            n=2**14,
            r=8,
            p=1,
            dklen=len(hash_armazenado),
        )
        return hmac.compare_digest(hash_calculado, hash_armazenado)
    except (ValueError, TypeError):
        logger.warning("Formato inválido de salt ou hash armazenado.")
        return False


def autenticar_usuario(db_file: str, usuario: str, senha: str) -> str:
    """Autentica um usuário no banco SQLite usando consulta parametrizada e hash seguro."""
    if not isinstance(usuario, str) or not isinstance(senha, str) or not usuario or not senha:
        return "Acesso Negado"

    try:
        with closing(sqlite3.connect(db_file)) as conn:
            cursor = conn.cursor()
            # Consulta parametrizada: o '?' impede que a entrada altere a estrutura do SQL
            cursor.execute(
                "SELECT senha_salt, senha_hash FROM usuarios WHERE usuario = ?",
                (usuario,),
            )
            registro = cursor.fetchone()

        if registro is None:
            # Executa o scrypt mesmo assim para dificultar enumeração de usuários por tempo
            verificar_senha(senha, _DUMMY_SALT_HEX, _DUMMY_HASH_HEX)
            return "Acesso Negado"

        salt_hex, hash_armazenado_hex = registro
        if verificar_senha(senha, salt_hex, hash_armazenado_hex):
            return "Acesso Permitido"

    except sqlite3.Error:
        # Registra internamente para auditoria sem vazar detalhes do banco para o usuário
        logger.exception("Erro ao consultar credenciais no banco de dados.")

    return "Acesso Negado"