import mysql.connector
from mysql.connector import pooling, Error

from config import Config


_pool = None


def _get_pool():
    global _pool
    if _pool is None:
        _pool = pooling.MySQLConnectionPool(
            pool_name=Config.DB_POOL_NAME,
            pool_size=Config.DB_POOL_SIZE,
            pool_reset_session=True,
            host=Config.DB_HOST,
            user=Config.DB_USER,
            password=Config.DB_PASSWORD,
            database=Config.DB_NAME,
            port=Config.DB_PORT,
        )
    return _pool


def get_connection():
    try:
        return _get_pool().get_connection()
    except Error as e:
        raise RuntimeError(f"Database connection failed: {e}")


def execute_query(query, params=None, fetch=False, fetchone=False, commit=False):
    conn = get_connection()
    cursor = conn.cursor(dictionary=True)
    try:
        cursor.execute(query, params or ())
        if commit:
            conn.commit()
            return cursor.lastrowid
        if fetchone:
            return cursor.fetchone()
        if fetch:
            return cursor.fetchall()
        return cursor.rowcount
    finally:
        cursor.close()
        conn.close()