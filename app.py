"""
CodeTrainer — Тренажёр программирования
Единый файл: Flask-сервер + БД + API + начальные данные
"""
import os
from dotenv import load_dotenv
load_dotenv()
import json
import hashlib
import secrets
import tempfile
import subprocess
import sqlite3
import time
import collections
import threading
import resource
import urllib.request
import urllib.error
import psycopg2
from flask import Flask, request, jsonify, send_from_directory, redirect
from flask_cors import CORS

# ===== Config =====
DATABASE_URL = os.environ.get(
    "DATABASE_URL",
    "postgresql://codetrainer:codetrainer@localhost:5432/codetrainer"
)
BASE_DIR = os.path.dirname(os.path.abspath(__file__))

# ===== Flask App =====
app = Flask(__name__, static_folder=None)
CORS(app)

# ===== T-Bank Payment Config =====
TBANK_TERMINAL_KEY = os.environ.get("TBANK_TERMINAL_KEY", "")
TBANK_PASSWORD = os.environ.get("TBANK_PASSWORD", "")
TBANK_API_URL = "https://securepay.tinkoff.ru/v2"

PLAN_PRICES = {
    "quiz": 1000,               # 10 руб. (тест)
    "education": 29900,         # 299 руб/мес
    "education_year": 149900,   # 1499 руб/год
    "corporate": 59900,         # 599 руб/мес
    "corporate_year": 299900,   # 2999 руб/год
}
PLAN_NAMES = {
    "quiz": "BearCode Quiz",
    "education": "BearCode Education (месяц)",
    "education_year": "BearCode Education (год)",
    "corporate": "BearCode Hire (месяц)",
    "corporate_year": "BearCode Hire (год)",
}
PLAN_DURATIONS_DAYS = {
    "quiz": 30,
    "education": 30,
    "education_year": 365,
    "corporate": 30,
    "corporate_year": 365,
}

def tbank_token(params: dict) -> str:
    excluded = {"Token", "Receipt", "DATA", "Items"}
    items = sorted((k, v) for k, v in params.items() if k not in excluded)
    # T-Bank expects booleans as lowercase strings (true/false), not Python's True/False
    def _val(v):
        if isinstance(v, bool):
            return "true" if v else "false"
        return str(v)
    concat = "".join(_val(v) for _, v in items)
    return hashlib.sha256(concat.encode("utf-8")).hexdigest()

def tbank_call(method: str, params: dict) -> dict:
    import json as _json
    url = f"{TBANK_API_URL}/{method}"
    data = _json.dumps(params).encode("utf-8")
    req = urllib.request.Request(url, data=data, headers={"Content-Type": "application/json"})
    try:
        with urllib.request.urlopen(req, timeout=10) as resp:
            return _json.loads(resp.read())
    except Exception as e:
        return {"Success": False, "ErrorCode": "NETWORK_ERROR", "Message": str(e)}


# ===== Rate Limiting =====
_rl_lock = threading.Lock()
_rl_buckets: dict[str, list[float]] = collections.defaultdict(list)

def _check_rate_limit(key: str, max_requests: int, window_seconds: int) -> bool:
    """Returns True if allowed, False if rate limit exceeded."""
    now = time.time()
    with _rl_lock:
        timestamps = _rl_buckets[key]
        # Remove old entries outside the window
        cutoff = now - window_seconds
        _rl_buckets[key] = [t for t in timestamps if t > cutoff]
        if len(_rl_buckets[key]) >= max_requests:
            return False
        _rl_buckets[key].append(now)
        return True


# ===== Auth Helpers =====
def hash_password(password, salt=None):
    if salt is None:
        salt = secrets.token_hex(16)
    h = hashlib.sha256((salt + password).encode()).hexdigest()
    return f"{salt}:{h}"


def check_password(password, stored):
    salt, _ = stored.split(":", 1)
    return hash_password(password, salt) == stored


def get_current_user(conn):
    """Extract user from Authorization header (token-based)."""
    auth = request.headers.get("Authorization", "")
    if not auth.startswith("Bearer "):
        return None
    token = auth[7:]
    cur = conn.cursor()
    cur.execute("SELECT id, username, is_admin, is_super_admin, subscription_plan FROM users WHERE token = %s", (token,))
    row = cur.fetchone()
    cur.close()
    if row:
        return {"id": row[0], "username": row[1], "is_admin": row[2], "is_super_admin": row[3], "subscription_plan": row[4] or "free"}
    return None


def require_admin():
    """Check that request comes from admin. Returns (conn, user) or raises."""
    conn = get_conn()
    user = get_current_user(conn)
    if not user or not user["is_admin"]:
        conn.close()
        return None, None
    return conn, user


def require_super_admin():
    """Check that request comes from super admin. Returns (conn, user) or raises."""
    conn = get_conn()
    user = get_current_user(conn)
    if not user or not user.get("is_super_admin"):
        conn.close()
        return None, None
    return conn, user


# ===== Database =====
def get_conn():
    return psycopg2.connect(DATABASE_URL)


def init_db():
    conn = get_conn()
    cur = conn.cursor()
    cur.execute("""
    CREATE TABLE IF NOT EXISTS users (
        id SERIAL PRIMARY KEY,
        username VARCHAR(100) UNIQUE NOT NULL,
        password_hash TEXT NOT NULL,
        is_admin BOOLEAN DEFAULT FALSE,
        token VARCHAR(100),
        created_at TIMESTAMP DEFAULT NOW()
    );
    """)
    cur.execute("""
    ALTER TABLE users ADD COLUMN IF NOT EXISTS is_super_admin BOOLEAN DEFAULT FALSE;
    """)
    cur.execute("""
    CREATE TABLE IF NOT EXISTS problems (
        id SERIAL PRIMARY KEY,
        title VARCHAR(255) NOT NULL,
        description TEXT NOT NULL,
        difficulty VARCHAR(20) NOT NULL DEFAULT 'easy',
        languages TEXT[] NOT NULL DEFAULT '{python,cpp}',
        starter_code_python TEXT DEFAULT '',
        starter_code_cpp TEXT DEFAULT '',
        created_at TIMESTAMP DEFAULT NOW()
    );
    """)
    cur.execute("""
    CREATE TABLE IF NOT EXISTS test_cases (
        id SERIAL PRIMARY KEY,
        problem_id INTEGER REFERENCES problems(id) ON DELETE CASCADE,
        input TEXT NOT NULL,
        expected_output TEXT NOT NULL,
        is_sample BOOLEAN DEFAULT FALSE
    );
    """)
    cur.execute("""
    CREATE TABLE IF NOT EXISTS speed_questions (
        id SERIAL PRIMARY KEY,
        question_type VARCHAR(50) NOT NULL,
        language VARCHAR(20) NOT NULL DEFAULT 'python',
        question_text TEXT NOT NULL,
        code_snippet TEXT DEFAULT '',
        options TEXT[] DEFAULT '{}',
        correct_answer TEXT NOT NULL,
        difficulty VARCHAR(20) NOT NULL DEFAULT 'easy'
    );
    """)
    cur.execute("""
    CREATE TABLE IF NOT EXISTS typing_texts (
        id SERIAL PRIMARY KEY,
        title VARCHAR(255) NOT NULL,
        language VARCHAR(20) NOT NULL,
        code_text TEXT NOT NULL,
        difficulty VARCHAR(20) NOT NULL DEFAULT 'easy'
    );
    """)
    cur.execute("""
    CREATE TABLE IF NOT EXISTS submissions (
        id SERIAL PRIMARY KEY,
        problem_id INTEGER REFERENCES problems(id) ON DELETE CASCADE,
        language VARCHAR(20) NOT NULL,
        code TEXT NOT NULL,
        status VARCHAR(20) NOT NULL,
        results JSONB DEFAULT '[]',
        created_at TIMESTAMP DEFAULT NOW()
    );
    """)
    cur.execute("""
    ALTER TABLE submissions ADD COLUMN IF NOT EXISTS user_id INTEGER REFERENCES users(id) ON DELETE SET NULL;
    """)
    cur.execute("""
    ALTER TABLE problems ADD COLUMN IF NOT EXISTS topic VARCHAR(100) DEFAULT '';
    """)
    cur.execute("""
    ALTER TABLE problems ADD COLUMN IF NOT EXISTS schema_sql TEXT DEFAULT '';
    """)
    cur.execute("""
    ALTER TABLE problems ADD COLUMN IF NOT EXISTS starter_code_sql TEXT DEFAULT '';
    """)
    cur.execute("""
    CREATE TABLE IF NOT EXISTS saved_code (
        user_id INTEGER REFERENCES users(id) ON DELETE CASCADE,
        problem_id INTEGER REFERENCES problems(id) ON DELETE CASCADE,
        language VARCHAR(20) NOT NULL,
        code TEXT NOT NULL,
        updated_at TIMESTAMP DEFAULT NOW(),
        PRIMARY KEY (user_id, problem_id, language)
    );
    """)
    cur.execute("""
    CREATE TABLE IF NOT EXISTS ai_suggestions (
        id SERIAL PRIMARY KEY,
        user_id INTEGER REFERENCES users(id) ON DELETE SET NULL,
        username VARCHAR(100),
        task_type VARCHAR(20) NOT NULL,
        task_data JSONB NOT NULL,
        status VARCHAR(20) DEFAULT 'pending',
        created_at TIMESTAMP DEFAULT NOW()
    );
    """)
    cur.execute("""
    CREATE TABLE IF NOT EXISTS sql_schemas (
        id SERIAL PRIMARY KEY,
        name VARCHAR(255) NOT NULL,
        description TEXT DEFAULT '',
        schema_sql TEXT NOT NULL
    );
    """)
    cur.execute("""
    CREATE TABLE IF NOT EXISTS sql_test_databases (
        id SERIAL PRIMARY KEY,
        schema_id INTEGER REFERENCES sql_schemas(id) ON DELETE CASCADE,
        name VARCHAR(255) NOT NULL,
        data_sql TEXT NOT NULL DEFAULT ''
    );
    """)
    cur.execute("ALTER TABLE problems ADD COLUMN IF NOT EXISTS schema_id INTEGER REFERENCES sql_schemas(id) ON DELETE SET NULL;")
    cur.execute("ALTER TABLE problems ADD COLUMN IF NOT EXISTS solution_sql TEXT DEFAULT '';")
    cur.execute("ALTER TABLE test_cases ADD COLUMN IF NOT EXISTS test_db_id INTEGER REFERENCES sql_test_databases(id) ON DELETE CASCADE;")
    cur.execute("ALTER TABLE problems ADD COLUMN IF NOT EXISTS starter_codes JSONB DEFAULT '{}';")
    cur.execute("""
    ALTER TABLE users ADD COLUMN IF NOT EXISTS subscription_plan VARCHAR(20) DEFAULT 'free';
    """)
    cur.execute("ALTER TABLE users ADD COLUMN IF NOT EXISTS bonus_balance INTEGER DEFAULT 0;")
    cur.execute("""
    CREATE TABLE IF NOT EXISTS subscriptions (
        id SERIAL PRIMARY KEY,
        user_id INTEGER REFERENCES users(id) ON DELETE CASCADE,
        plan VARCHAR(20) NOT NULL DEFAULT 'free',
        expires_at TIMESTAMP,
        created_at TIMESTAMP DEFAULT NOW()
    );
    """)
    cur.execute("""
    CREATE TABLE IF NOT EXISTS payment_orders (
        id SERIAL PRIMARY KEY,
        order_id VARCHAR(64) UNIQUE NOT NULL,
        user_id INTEGER REFERENCES users(id) ON DELETE CASCADE,
        plan VARCHAR(20) NOT NULL,
        amount INTEGER NOT NULL,
        status VARCHAR(20) DEFAULT 'pending',
        payment_id VARCHAR(64),
        email VARCHAR(255),
        created_at TIMESTAMP DEFAULT NOW()
    );
    ALTER TABLE payment_orders ADD COLUMN IF NOT EXISTS email VARCHAR(255);
    """)
    cur.execute("""
    CREATE TABLE IF NOT EXISTS classes (
        id SERIAL PRIMARY KEY,
        teacher_id INTEGER REFERENCES users(id) ON DELETE CASCADE,
        name VARCHAR(255) NOT NULL,
        join_code VARCHAR(20) UNIQUE NOT NULL,
        max_students INTEGER DEFAULT 30,
        created_at TIMESTAMP DEFAULT NOW()
    );
    """)
    cur.execute("""
    CREATE TABLE IF NOT EXISTS class_members (
        class_id INTEGER REFERENCES classes(id) ON DELETE CASCADE,
        student_id INTEGER REFERENCES users(id) ON DELETE CASCADE,
        joined_at TIMESTAMP DEFAULT NOW(),
        PRIMARY KEY (class_id, student_id)
    );
    """)
    cur.execute("""
    CREATE TABLE IF NOT EXISTS problem_sets (
        id SERIAL PRIMARY KEY,
        owner_id INTEGER REFERENCES users(id) ON DELETE CASCADE,
        class_id INTEGER REFERENCES classes(id) ON DELETE SET NULL,
        name VARCHAR(255) NOT NULL,
        description TEXT DEFAULT '',
        is_private BOOLEAN DEFAULT FALSE,
        task_type VARCHAR(100) DEFAULT '',
        created_at TIMESTAMP DEFAULT NOW()
    );
    """)
    cur.execute("""
    CREATE TABLE IF NOT EXISTS problem_set_items (
        set_id INTEGER REFERENCES problem_sets(id) ON DELETE CASCADE,
        problem_id INTEGER REFERENCES problems(id) ON DELETE CASCADE,
        position INTEGER DEFAULT 0,
        PRIMARY KEY (set_id, problem_id)
    );
    """)
    cur.execute("""
    CREATE TABLE IF NOT EXISTS cheat_events (
        id SERIAL PRIMARY KEY,
        user_id INTEGER REFERENCES users(id) ON DELETE CASCADE,
        problem_id INTEGER,
        session_token VARCHAR(100),
        event_type VARCHAR(50) NOT NULL,
        details JSONB DEFAULT '{}',
        created_at TIMESTAMP DEFAULT NOW()
    );
    """)
    cur.execute("""
    CREATE TABLE IF NOT EXISTS interview_sessions (
        id SERIAL PRIMARY KEY,
        interviewer_id INTEGER REFERENCES users(id) ON DELETE CASCADE,
        candidate_email VARCHAR(255),
        candidate_name VARCHAR(255),
        problem_ids INTEGER[] DEFAULT '{}',
        access_token VARCHAR(100) UNIQUE NOT NULL,
        status VARCHAR(20) DEFAULT 'pending',
        anti_cheat BOOLEAN DEFAULT TRUE,
        created_at TIMESTAMP DEFAULT NOW(),
        started_at TIMESTAMP,
        completed_at TIMESTAMP
    );
    """)
    cur.execute("""
    CREATE TABLE IF NOT EXISTS monthly_scores (
        user_id INTEGER REFERENCES users(id) ON DELETE CASCADE,
        year INTEGER NOT NULL,
        month INTEGER NOT NULL,
        score INTEGER DEFAULT 0,
        PRIMARY KEY (user_id, year, month)
    );
    """)
    cur.execute("""
    CREATE TABLE IF NOT EXISTS user_streaks (
        user_id INTEGER REFERENCES users(id) ON DELETE CASCADE PRIMARY KEY,
        current_streak INTEGER DEFAULT 0,
        max_streak INTEGER DEFAULT 0,
        last_activity_date DATE
    );
    """)
    cur.execute("""
    CREATE TABLE IF NOT EXISTS achievements (
        id SERIAL PRIMARY KEY,
        user_id INTEGER REFERENCES users(id) ON DELETE CASCADE,
        achievement_type VARCHAR(50) NOT NULL,
        unlocked_at TIMESTAMP DEFAULT NOW(),
        UNIQUE (user_id, achievement_type)
    );
    """)
    cur.execute("""
    CREATE TABLE IF NOT EXISTS homeworks (
        id SERIAL PRIMARY KEY,
        class_id INTEGER REFERENCES classes(id) ON DELETE CASCADE,
        teacher_id INTEGER REFERENCES users(id) ON DELETE CASCADE,
        title VARCHAR(255) NOT NULL,
        problem_ids INTEGER[] DEFAULT '{}',
        deadline DATE,
        created_at TIMESTAMP DEFAULT NOW()
    );
    """)
    cur.execute("""
    CREATE TABLE IF NOT EXISTS teacher_comments (
        id SERIAL PRIMARY KEY,
        teacher_id INTEGER REFERENCES users(id) ON DELETE CASCADE,
        student_id INTEGER REFERENCES users(id) ON DELETE CASCADE,
        class_id INTEGER REFERENCES classes(id) ON DELETE CASCADE,
        problem_id INTEGER REFERENCES problems(id) ON DELETE CASCADE,
        comment TEXT NOT NULL,
        created_at TIMESTAMP DEFAULT NOW()
    );
    """)
    cur.execute("""
    CREATE TABLE IF NOT EXISTS interview_templates (
        id SERIAL PRIMARY KEY,
        owner_id INTEGER REFERENCES users(id) ON DELETE CASCADE,
        title VARCHAR(255) NOT NULL,
        position VARCHAR(255) DEFAULT '',
        description TEXT DEFAULT '',
        problem_ids INTEGER[] DEFAULT '{}',
        anti_cheat BOOLEAN DEFAULT TRUE,
        created_at TIMESTAMP DEFAULT NOW()
    );
    """)
    cur.execute("""
    CREATE TABLE IF NOT EXISTS interview_scores (
        id SERIAL PRIMARY KEY,
        interview_id INTEGER REFERENCES interview_sessions(id) ON DELETE CASCADE UNIQUE,
        score INTEGER,
        verdict VARCHAR(50) DEFAULT '',
        notes TEXT DEFAULT '',
        scored_at TIMESTAMP DEFAULT NOW()
    );
    """)
    cur.execute("""
    CREATE TABLE IF NOT EXISTS exam_sessions (
        id SERIAL PRIMARY KEY,
        class_id INTEGER REFERENCES classes(id) ON DELETE CASCADE,
        teacher_id INTEGER REFERENCES users(id) ON DELETE CASCADE,
        student_id INTEGER REFERENCES users(id) ON DELETE CASCADE,
        homework_id INTEGER REFERENCES homeworks(id) ON DELETE CASCADE,
        problem_ids INTEGER[] DEFAULT '{}',
        time_limit_minutes INTEGER DEFAULT 60,
        status VARCHAR(20) DEFAULT 'active',
        started_at TIMESTAMP DEFAULT NOW(),
        completed_at TIMESTAMP,
        results JSONB DEFAULT '{}'
    );
    """)
    cur.execute("""
    CREATE TABLE IF NOT EXISTS company_profiles (
        id SERIAL PRIMARY KEY,
        user_id INTEGER REFERENCES users(id) ON DELETE CASCADE UNIQUE,
        company_name VARCHAR(255) DEFAULT '',
        logo_url TEXT DEFAULT '',
        brand_color VARCHAR(20) DEFAULT '#00d4c8',
        updated_at TIMESTAMP DEFAULT NOW()
    );
    """)
    cur.execute("""
    ALTER TABLE interview_sessions ADD COLUMN IF NOT EXISTS template_id INTEGER REFERENCES interview_templates(id) ON DELETE SET NULL;
    """)
    cur.execute("ALTER TABLE submissions ADD COLUMN IF NOT EXISTS session_token VARCHAR(100);")
    # Quiz tables
    cur.execute("""
    CREATE TABLE IF NOT EXISTS quizzes (
        id SERIAL PRIMARY KEY,
        owner_id INTEGER REFERENCES users(id) ON DELETE CASCADE,
        title VARCHAR(255) NOT NULL,
        description TEXT DEFAULT '',
        is_public BOOLEAN DEFAULT FALSE,
        created_at TIMESTAMP DEFAULT NOW()
    );
    """)
    cur.execute("""
    CREATE TABLE IF NOT EXISTS quiz_questions (
        id SERIAL PRIMARY KEY,
        quiz_id INTEGER REFERENCES quizzes(id) ON DELETE CASCADE,
        question_text TEXT NOT NULL,
        question_type VARCHAR(20) DEFAULT 'multiple_choice',
        options JSONB DEFAULT '[]',
        correct_answer TEXT DEFAULT '0',
        correct_text VARCHAR(500) DEFAULT '',
        points INTEGER DEFAULT 1,
        order_index INTEGER DEFAULT 0
    );
    """)
    cur.execute("ALTER TABLE quiz_questions ALTER COLUMN correct_answer TYPE TEXT USING correct_answer::TEXT;")
    cur.execute("""
    CREATE TABLE IF NOT EXISTS quiz_submissions (
        id SERIAL PRIMARY KEY,
        quiz_id INTEGER REFERENCES quizzes(id) ON DELETE CASCADE,
        user_id INTEGER REFERENCES users(id) ON DELETE CASCADE,
        answers JSONB DEFAULT '{}',
        score INTEGER DEFAULT 0,
        total INTEGER DEFAULT 0,
        percent INTEGER DEFAULT 0,
        completed_at TIMESTAMP DEFAULT NOW()
    );
    """)
    # Lesson sessions table for real-time classroom
    cur.execute("""
    CREATE TABLE IF NOT EXISTS lesson_sessions (
        id SERIAL PRIMARY KEY,
        class_id INTEGER REFERENCES classes(id) ON DELETE CASCADE,
        teacher_id INTEGER REFERENCES users(id) ON DELETE CASCADE,
        join_code VARCHAR(20) NOT NULL,
        active_problem_id INTEGER REFERENCES problems(id) ON DELETE SET NULL,
        active_quiz_id INTEGER REFERENCES quizzes(id) ON DELETE SET NULL,
        demo_code TEXT DEFAULT '',
        status VARCHAR(20) DEFAULT 'active',
        created_at TIMESTAMP DEFAULT NOW(),
        ended_at TIMESTAMP
    );
    """)
    # Trial period tracking
    cur.execute("ALTER TABLE users ADD COLUMN IF NOT EXISTS trial_ends_at TIMESTAMP;")
    # OAuth provider columns
    cur.execute("ALTER TABLE users ADD COLUMN IF NOT EXISTS telegram_id VARCHAR(64);")
    cur.execute("ALTER TABLE users ADD COLUMN IF NOT EXISTS yandex_id VARCHAR(64);")
    # Phone number for cross-provider deduplication and account linking
    cur.execute("ALTER TABLE users ADD COLUMN IF NOT EXISTS phone_number VARCHAR(20);")
    # Track which phones have already used the trial period
    cur.execute("""
    CREATE TABLE IF NOT EXISTS phone_used_trial (
        phone VARCHAR(20) PRIMARY KEY,
        used_at TIMESTAMP DEFAULT NOW()
    );
    """)
    # Quiz conduct sessions (live quiz for class)
    cur.execute("""
    CREATE TABLE IF NOT EXISTS quiz_conduct_sessions (
        id SERIAL PRIMARY KEY,
        quiz_id INTEGER REFERENCES quizzes(id) ON DELETE CASCADE,
        teacher_id INTEGER REFERENCES users(id) ON DELETE CASCADE,
        class_id INTEGER REFERENCES classes(id) ON DELETE SET NULL,
        join_code VARCHAR(20) UNIQUE NOT NULL,
        current_question INTEGER DEFAULT 0,
        status VARCHAR(20) DEFAULT 'waiting',
        created_at TIMESTAMP DEFAULT NOW()
    );
    """)
    cur.execute("""
    CREATE TABLE IF NOT EXISTS quiz_conduct_answers (
        id SERIAL PRIMARY KEY,
        session_id INTEGER REFERENCES quiz_conduct_sessions(id) ON DELETE CASCADE,
        user_id INTEGER REFERENCES users(id) ON DELETE SET NULL,
        question_index INTEGER NOT NULL,
        answer INTEGER,
        answer_text TEXT,
        is_correct BOOLEAN DEFAULT FALSE,
        answered_at TIMESTAMP DEFAULT NOW(),
        guest_token VARCHAR(64),
        guest_name VARCHAR(100)
    );
    """)
    # Add guest columns if they don't exist (migration)
    cur.execute("ALTER TABLE quiz_conduct_answers ADD COLUMN IF NOT EXISTS guest_token VARCHAR(64);")
    cur.execute("ALTER TABLE quiz_conduct_answers ADD COLUMN IF NOT EXISTS guest_name VARCHAR(100);")
    # Unique indexes to prevent duplicate answers per question per user/guest
    cur.execute("""
    CREATE UNIQUE INDEX IF NOT EXISTS uq_quiz_conduct_user_answer
        ON quiz_conduct_answers (session_id, user_id, question_index)
        WHERE user_id IS NOT NULL;
    """)
    cur.execute("""
    CREATE UNIQUE INDEX IF NOT EXISTS uq_quiz_conduct_guest_answer
        ON quiz_conduct_answers (session_id, guest_token, question_index)
        WHERE guest_token IS NOT NULL AND user_id IS NULL;
    """)
    cur.execute("""
    CREATE TABLE IF NOT EXISTS telegram_login_tokens (
        token VARCHAR(64) PRIMARY KEY,
        tg_id VARCHAR(64),
        tg_username VARCHAR(255),
        created_at TIMESTAMP DEFAULT NOW(),
        expires_at TIMESTAMP NOT NULL,
        used BOOLEAN DEFAULT FALSE
    );
    """)
    # Lesson enhancements
    cur.execute("ALTER TABLE lesson_sessions ADD COLUMN IF NOT EXISTS active_speed_qid INTEGER;")
    cur.execute("ALTER TABLE homeworks ADD COLUMN IF NOT EXISTS speed_question_ids INTEGER[] DEFAULT '{}';")
    cur.execute("""
    CREATE TABLE IF NOT EXISTS lesson_student_presence (
        lesson_id INTEGER REFERENCES lesson_sessions(id) ON DELETE CASCADE,
        student_id INTEGER REFERENCES users(id) ON DELETE CASCADE,
        last_seen TIMESTAMP DEFAULT NOW(),
        live_code TEXT DEFAULT '',
        problem_status VARCHAR(20) DEFAULT 'working',
        teacher_override_code TEXT DEFAULT NULL,
        PRIMARY KEY (lesson_id, student_id)
    );
    """)
    # Teacher private content (speed questions, typing texts)
    cur.execute("""
    CREATE TABLE IF NOT EXISTS teacher_speed_questions (
        id SERIAL PRIMARY KEY,
        owner_id INTEGER REFERENCES users(id) ON DELETE CASCADE,
        question_type VARCHAR(20) DEFAULT 'output',
        language VARCHAR(20) DEFAULT 'python',
        question_text TEXT NOT NULL,
        code_snippet TEXT DEFAULT '',
        options JSONB DEFAULT '[]',
        correct_answer TEXT DEFAULT '',
        difficulty VARCHAR(20) DEFAULT 'easy',
        created_at TIMESTAMP DEFAULT NOW()
    );
    """)
    cur.execute("""
    CREATE TABLE IF NOT EXISTS teacher_typing_texts (
        id SERIAL PRIMARY KEY,
        owner_id INTEGER REFERENCES users(id) ON DELETE CASCADE,
        title VARCHAR(255) NOT NULL,
        language VARCHAR(20) DEFAULT 'python',
        code_text TEXT NOT NULL,
        difficulty VARCHAR(20) DEFAULT 'easy',
        created_at TIMESTAMP DEFAULT NOW()
    );
    """)
    cur.execute("ALTER TABLE lesson_sessions ADD COLUMN IF NOT EXISTS active_teacher_sqid INTEGER;")
    cur.execute("ALTER TABLE lesson_sessions ADD COLUMN IF NOT EXISTS active_typing_tid INTEGER;")
    cur.execute("ALTER TABLE lesson_sessions ADD COLUMN IF NOT EXISTS active_typing_is_teacher BOOLEAN DEFAULT FALSE;")

    # ===== EDU MODE v2 =====
    # Teacher private problems
    cur.execute("""
    CREATE TABLE IF NOT EXISTS teacher_problems (
        id SERIAL PRIMARY KEY,
        owner_id INTEGER REFERENCES users(id) ON DELETE CASCADE,
        title VARCHAR(255) NOT NULL,
        description TEXT NOT NULL,
        difficulty VARCHAR(20) DEFAULT 'easy',
        languages TEXT[] DEFAULT '{python}',
        starter_code_python TEXT DEFAULT '',
        starter_code_cpp TEXT DEFAULT '',
        starter_code_sql TEXT DEFAULT '',
        test_cases JSONB DEFAULT '[]',
        topic VARCHAR(100) DEFAULT '',
        created_at TIMESTAMP DEFAULT NOW()
    );
    """)

    # Teacher sets (collections of tasks)
    cur.execute("""
    CREATE TABLE IF NOT EXISTS teacher_sets (
        id SERIAL PRIMARY KEY,
        owner_id INTEGER REFERENCES users(id) ON DELETE CASCADE,
        name VARCHAR(255) NOT NULL,
        description TEXT DEFAULT '',
        created_at TIMESTAMP DEFAULT NOW()
    );
    """)
    cur.execute("""
    CREATE TABLE IF NOT EXISTS teacher_set_items (
        id SERIAL PRIMARY KEY,
        set_id INTEGER REFERENCES teacher_sets(id) ON DELETE CASCADE,
        item_type VARCHAR(30) NOT NULL,
        item_id INTEGER NOT NULL,
        position INTEGER DEFAULT 0
    );
    """)

    # Tutoring individual students
    cur.execute("""
    CREATE TABLE IF NOT EXISTS tutor_students (
        id SERIAL PRIMARY KEY,
        teacher_id INTEGER REFERENCES users(id) ON DELETE CASCADE,
        student_id INTEGER REFERENCES users(id) ON DELETE CASCADE,
        added_at TIMESTAMP DEFAULT NOW(),
        UNIQUE(teacher_id, student_id)
    );
    """)
    cur.execute("""
    CREATE TABLE IF NOT EXISTS tutor_invites (
        id SERIAL PRIMARY KEY,
        teacher_id INTEGER REFERENCES users(id) ON DELETE CASCADE,
        invite_code VARCHAR(20) UNIQUE NOT NULL,
        created_at TIMESTAMP DEFAULT NOW(),
        expires_at TIMESTAMP NOT NULL
    );
    """)

    # New teacher exams with variants and join codes
    cur.execute("""
    CREATE TABLE IF NOT EXISTS teacher_exams (
        id SERIAL PRIMARY KEY,
        owner_id INTEGER REFERENCES users(id) ON DELETE CASCADE,
        title VARCHAR(255) NOT NULL,
        description TEXT DEFAULT '',
        join_code VARCHAR(20) UNIQUE NOT NULL,
        time_limit_minutes INTEGER DEFAULT 60,
        status VARCHAR(20) DEFAULT 'draft',
        target_class_id INTEGER REFERENCES classes(id) ON DELETE SET NULL,
        target_student_id INTEGER REFERENCES users(id) ON DELETE SET NULL,
        created_at TIMESTAMP DEFAULT NOW(),
        opened_at TIMESTAMP,
        closed_at TIMESTAMP
    );
    """)
    cur.execute("""
    CREATE TABLE IF NOT EXISTS teacher_exam_tasks (
        id SERIAL PRIMARY KEY,
        exam_id INTEGER REFERENCES teacher_exams(id) ON DELETE CASCADE,
        position INTEGER DEFAULT 0,
        task_type VARCHAR(30) DEFAULT 'problem'
    );
    """)
    cur.execute("""
    CREATE TABLE IF NOT EXISTS teacher_exam_variants (
        id SERIAL PRIMARY KEY,
        task_id INTEGER REFERENCES teacher_exam_tasks(id) ON DELETE CASCADE,
        item_type VARCHAR(30) NOT NULL,
        item_id INTEGER NOT NULL,
        is_teacher_problem BOOLEAN DEFAULT FALSE
    );
    """)
    cur.execute("""
    CREATE TABLE IF NOT EXISTS teacher_exam_sessions (
        id SERIAL PRIMARY KEY,
        exam_id INTEGER REFERENCES teacher_exams(id) ON DELETE CASCADE,
        student_id INTEGER REFERENCES users(id) ON DELETE CASCADE,
        assigned_variants JSONB DEFAULT '{}',
        status VARCHAR(20) DEFAULT 'active',
        started_at TIMESTAMP DEFAULT NOW(),
        completed_at TIMESTAMP,
        results JSONB DEFAULT '{}'
    );
    """)

    # Per-student lesson assignments
    cur.execute("""
    CREATE TABLE IF NOT EXISTS lesson_student_assignments (
        id SERIAL PRIMARY KEY,
        lesson_id INTEGER REFERENCES lesson_sessions(id) ON DELETE CASCADE,
        student_id INTEGER REFERENCES users(id) ON DELETE CASCADE,
        assignment_type VARCHAR(30) NOT NULL,
        assignment_data JSONB DEFAULT '{}',
        assigned_at TIMESTAMP DEFAULT NOW(),
        UNIQUE(lesson_id, student_id)
    );
    """)

    conn.commit()
    cur.close()
    conn.close()


# ===== Seed Data =====
SEED_PROBLEMS = [
    {
        "title": "Сумма двух чисел",
        "description": "Даны два целых числа a и b. Выведите их сумму.\n\n**Входные данные:** Два целых числа a и b, каждое на отдельной строке.\n\n**Выходные данные:** Одно число — сумма a и b.",
        "difficulty": "easy", "languages": ["python", "cpp"],
        "starter_python": "a = int(input())\nb = int(input())\n# Ваш код здесь\n",
        "starter_cpp": "#include <iostream>\nusing namespace std;\n\nint main() {\n    int a, b;\n    cin >> a >> b;\n    // Ваш код здесь\n    return 0;\n}\n",
        "tests": [
            {"input": "2\n3", "output": "5", "sample": True},
            {"input": "-1\n1", "output": "0", "sample": True},
            {"input": "100\n200", "output": "300", "sample": False},
            {"input": "0\n0", "output": "0", "sample": False},
        ]
    },
    {
        "title": "Чётное или нечётное",
        "description": "Дано целое число n. Выведите \"even\" если число чётное, иначе \"odd\".\n\n**Входные данные:** Одно целое число n.\n\n**Выходные данные:** Строка \"even\" или \"odd\".",
        "difficulty": "easy", "languages": ["python", "cpp"],
        "starter_python": "n = int(input())\n# Ваш код здесь\n",
        "starter_cpp": "#include <iostream>\nusing namespace std;\n\nint main() {\n    int n;\n    cin >> n;\n    // Ваш код здесь\n    return 0;\n}\n",
        "tests": [
            {"input": "4", "output": "even", "sample": True},
            {"input": "7", "output": "odd", "sample": True},
            {"input": "0", "output": "even", "sample": False},
            {"input": "-3", "output": "odd", "sample": False},
        ]
    },
    {
        "title": "Максимум из трёх",
        "description": "Даны три целых числа. Выведите наибольшее из них.\n\n**Входные данные:** Три целых числа, каждое на отдельной строке.\n\n**Выходные данные:** Наибольшее число.",
        "difficulty": "easy", "languages": ["python", "cpp"],
        "starter_python": "a = int(input())\nb = int(input())\nc = int(input())\n# Ваш код здесь\n",
        "starter_cpp": "#include <iostream>\nusing namespace std;\n\nint main() {\n    int a, b, c;\n    cin >> a >> b >> c;\n    // Ваш код здесь\n    return 0;\n}\n",
        "tests": [
            {"input": "1\n2\n3", "output": "3", "sample": True},
            {"input": "10\n5\n8", "output": "10", "sample": True},
            {"input": "-1\n-2\n-3", "output": "-1", "sample": False},
        ]
    },
    {
        "title": "Факториал",
        "description": "Дано неотрицательное целое число n (0 ≤ n ≤ 20). Вычислите n! (факториал n).\n\n**Входные данные:** Одно число n.\n\n**Выходные данные:** n!",
        "difficulty": "medium", "languages": ["python", "cpp"],
        "starter_python": "n = int(input())\n# Ваш код здесь\n",
        "starter_cpp": "#include <iostream>\nusing namespace std;\n\nint main() {\n    int n;\n    cin >> n;\n    // Ваш код здесь\n    return 0;\n}\n",
        "tests": [
            {"input": "5", "output": "120", "sample": True},
            {"input": "0", "output": "1", "sample": True},
            {"input": "10", "output": "3628800", "sample": False},
            {"input": "1", "output": "1", "sample": False},
        ]
    },
    {
        "title": "Перевернуть строку",
        "description": "Дана строка. Выведите её в обратном порядке.\n\n**Входные данные:** Одна строка.\n\n**Выходные данные:** Строка в обратном порядке.",
        "difficulty": "easy", "languages": ["python", "cpp"],
        "starter_python": "s = input()\n# Ваш код здесь\n",
        "starter_cpp": "#include <iostream>\n#include <string>\n#include <algorithm>\nusing namespace std;\n\nint main() {\n    string s;\n    getline(cin, s);\n    // Ваш код здесь\n    return 0;\n}\n",
        "tests": [
            {"input": "hello", "output": "olleh", "sample": True},
            {"input": "abcdef", "output": "fedcba", "sample": True},
            {"input": "a", "output": "a", "sample": False},
        ]
    },
    {
        "title": "Числа Фибоначчи",
        "description": "Дано число n (1 ≤ n ≤ 30). Выведите n-е число Фибоначчи (F1=1, F2=1, F3=2, ...).\n\n**Входные данные:** Одно число n.\n\n**Выходные данные:** n-е число Фибоначчи.",
        "difficulty": "medium", "languages": ["python", "cpp"],
        "starter_python": "n = int(input())\n# Ваш код здесь\n",
        "starter_cpp": "#include <iostream>\nusing namespace std;\n\nint main() {\n    int n;\n    cin >> n;\n    // Ваш код здесь\n    return 0;\n}\n",
        "tests": [
            {"input": "1", "output": "1", "sample": True},
            {"input": "6", "output": "8", "sample": True},
            {"input": "10", "output": "55", "sample": False},
            {"input": "20", "output": "6765", "sample": False},
        ]
    },
    {
        "title": "Подсчёт гласных",
        "description": "Дана строка из строчных латинских букв. Посчитайте количество гласных (a, e, i, o, u).\n\n**Входные данные:** Одна строка.\n\n**Выходные данные:** Количество гласных.",
        "difficulty": "easy", "languages": ["python", "cpp"],
        "starter_python": "s = input()\n# Ваш код здесь\n",
        "starter_cpp": "#include <iostream>\n#include <string>\nusing namespace std;\n\nint main() {\n    string s;\n    getline(cin, s);\n    // Ваш код здесь\n    return 0;\n}\n",
        "tests": [
            {"input": "hello", "output": "2", "sample": True},
            {"input": "aeiou", "output": "5", "sample": True},
            {"input": "xyz", "output": "0", "sample": False},
        ]
    },
    {
        "title": "Сумма массива",
        "description": "Дан массив из n целых чисел. Найдите их сумму.\n\n**Входные данные:** Первая строка — число n. Вторая строка — n чисел через пробел.\n\n**Выходные данные:** Сумма чисел.",
        "difficulty": "easy", "languages": ["python", "cpp"],
        "starter_python": "n = int(input())\nnums = list(map(int, input().split()))\n# Ваш код здесь\n",
        "starter_cpp": "#include <iostream>\nusing namespace std;\n\nint main() {\n    int n;\n    cin >> n;\n    // Ваш код здесь\n    return 0;\n}\n",
        "tests": [
            {"input": "5\n1 2 3 4 5", "output": "15", "sample": True},
            {"input": "3\n-1 0 1", "output": "0", "sample": True},
            {"input": "1\n42", "output": "42", "sample": False},
        ]
    },
    {
        "title": "Простое число",
        "description": "Дано натуральное число n (n ≥ 2). Определите, является ли оно простым. Выведите \"yes\" или \"no\".\n\n**Входные данные:** Одно число n.\n\n**Выходные данные:** \"yes\" или \"no\".",
        "difficulty": "medium", "languages": ["python", "cpp"],
        "starter_python": "n = int(input())\n# Ваш код здесь\n",
        "starter_cpp": "#include <iostream>\nusing namespace std;\n\nint main() {\n    int n;\n    cin >> n;\n    // Ваш код здесь\n    return 0;\n}\n",
        "tests": [
            {"input": "7", "output": "yes", "sample": True},
            {"input": "4", "output": "no", "sample": True},
            {"input": "2", "output": "yes", "sample": False},
            {"input": "97", "output": "yes", "sample": False},
            {"input": "100", "output": "no", "sample": False},
        ]
    },
    {
        "title": "Сортировка массива",
        "description": "Дан массив из n целых чисел. Отсортируйте его по возрастанию и выведите.\n\n**Входные данные:** Первая строка — число n. Вторая строка — n чисел через пробел.\n\n**Выходные данные:** n чисел через пробел в порядке возрастания.",
        "difficulty": "medium", "languages": ["python", "cpp"],
        "starter_python": "n = int(input())\nnums = list(map(int, input().split()))\n# Ваш код здесь\n",
        "starter_cpp": "#include <iostream>\n#include <algorithm>\nusing namespace std;\n\nint main() {\n    int n;\n    cin >> n;\n    // Ваш код здесь\n    return 0;\n}\n",
        "tests": [
            {"input": "5\n3 1 4 1 5", "output": "1 1 3 4 5", "sample": True},
            {"input": "3\n9 2 7", "output": "2 7 9", "sample": True},
            {"input": "1\n42", "output": "42", "sample": False},
        ]
    },
]

SEED_SPEED_QUESTIONS = [
    {"type": "output", "lang": "python", "text": "Что выведет этот код?", "code": "print(2 ** 3)", "options": ["6", "8", "9", "23"], "answer": "8", "diff": "easy"},
    {"type": "output", "lang": "python", "text": "Что выведет этот код?", "code": "x = [1, 2, 3]\nprint(len(x))", "options": ["2", "3", "4", "[1,2,3]"], "answer": "3", "diff": "easy"},
    {"type": "output", "lang": "python", "text": "Что выведет этот код?", "code": "print('hello'[1])", "options": ["h", "e", "l", "o"], "answer": "e", "diff": "easy"},
    {"type": "output", "lang": "python", "text": "Что выведет этот код?", "code": "x = 10\nprint(x % 3)", "options": ["0", "1", "3", "10"], "answer": "1", "diff": "easy"},
    {"type": "output", "lang": "python", "text": "Что выведет этот код?", "code": "print(list(range(5)))", "options": ["[0,1,2,3,4]", "[1,2,3,4,5]", "[0,1,2,3,4,5]", "5"], "answer": "[0,1,2,3,4]", "diff": "easy"},
    {"type": "output", "lang": "python", "text": "Что выведет этот код?", "code": "s = 'Python'\nprint(s[::-1])", "options": ["Python", "nohtyP", "P", "n"], "answer": "nohtyP", "diff": "medium"},
    {"type": "output", "lang": "python", "text": "Что выведет этот код?", "code": "print(type(3.14).__name__)", "options": ["int", "float", "str", "number"], "answer": "float", "diff": "medium"},
    {"type": "bug", "lang": "python", "text": "Найдите ошибку в коде. Какую строку нужно исправить?", "code": "for i in range(5)\n    print(i)", "options": ["Строка 1: пропущено двоеточие", "Строка 2: неправильный отступ", "Строка 1: range(5) неправильно", "Ошибки нет"], "answer": "Строка 1: пропущено двоеточие", "diff": "easy"},
    {"type": "bug", "lang": "python", "text": "Найдите ошибку в коде:", "code": "x = [1, 2, 3]\nprint(x[3])", "options": ["IndexError: индекс 3 выходит за пределы", "Нет ошибки, выведет 3", "TypeError", "SyntaxError"], "answer": "IndexError: индекс 3 выходит за пределы", "diff": "easy"},
    {"type": "fill", "lang": "python", "text": "Чем заполнить пропуск, чтобы вывести сумму списка?\n\nresult = ___(numbers)", "code": "numbers = [1, 2, 3, 4, 5]\nresult = ___(numbers)\nprint(result)", "options": ["sum", "len", "max", "add"], "answer": "sum", "diff": "easy"},
    {"type": "output", "lang": "cpp", "text": "Что выведет этот код?", "code": "#include <iostream>\nusing namespace std;\nint main() {\n    cout << 5 / 2;\n    return 0;\n}", "options": ["2", "2.5", "3", "2.0"], "answer": "2", "diff": "easy"},
    {"type": "output", "lang": "cpp", "text": "Что выведет этот код?", "code": "int x = 10;\ncout << x % 4;", "options": ["2", "2.5", "0", "4"], "answer": "2", "diff": "easy"},
    {"type": "bug", "lang": "cpp", "text": "Найдите ошибку:", "code": "int main() {\n    int x = 5\n    cout << x;\n    return 0;\n}", "options": ["Пропущена точка с запятой после int x = 5", "cout неправильно", "Нет return", "Ошибки нет"], "answer": "Пропущена точка с запятой после int x = 5", "diff": "easy"},
    {"type": "output", "lang": "cpp", "text": "Что выведет этот код?", "code": "for (int i = 0; i < 3; i++) {\n    cout << i << \" \";\n}", "options": ["0 1 2", "1 2 3", "0 1 2 3", "1 2"], "answer": "0 1 2", "diff": "easy"},
    {"type": "fill", "lang": "cpp", "text": "Чем заполнить пропуск для вывода размера вектора?", "code": "vector<int> v = {1, 2, 3};\ncout << v.___();", "options": ["size", "length", "count", "len"], "answer": "size", "diff": "medium"},
]

SEED_TYPING_TEXTS = [
    {"title": "Hello World (Python)", "lang": "python", "diff": "easy", "text": "print(\"Hello, World!\")\nname = input(\"Имя: \")\nprint(\"Привет, \" + name)"},
    {"title": "Цикл for (Python)", "lang": "python", "diff": "easy", "text": "for i in range(10):\n    print(i)\n\nfor x in [1, 2, 3]:\n    print(x * 2)"},
    {"title": "Функция (Python)", "lang": "python", "diff": "medium", "text": "def factorial(n):\n    if n <= 1:\n        return 1\n    return n * factorial(n - 1)\n\nprint(factorial(5))"},
    {"title": "Список (Python)", "lang": "python", "diff": "easy", "text": "numbers = [1, 2, 3, 4, 5]\ntotal = sum(numbers)\nprint(f\"Сумма: {total}\")\nprint(f\"Среднее: {total / len(numbers)}\")"},
    {"title": "Словарь (Python)", "lang": "python", "diff": "medium", "text": "student = {\n    \"name\": \"Алиса\",\n    \"age\": 12,\n    \"grade\": 5\n}\nfor key, value in student.items():\n    print(f\"{key}: {value}\")"},
    {"title": "Hello World (C++)", "lang": "cpp", "diff": "easy", "text": "#include <iostream>\nusing namespace std;\n\nint main() {\n    cout << \"Hello!\" << endl;\n    return 0;\n}"},
    {"title": "Цикл for (C++)", "lang": "cpp", "diff": "easy", "text": "for (int i = 0; i < 10; i++) {\n    cout << i << \" \";\n}\ncout << endl;"},
    {"title": "Функция (C++)", "lang": "cpp", "diff": "medium", "text": "int factorial(int n) {\n    if (n <= 1) return 1;\n    return n * factorial(n - 1);\n}\n\nint main() {\n    cout << factorial(5);\n    return 0;\n}"},
    {"title": "Массив (C++)", "lang": "cpp", "diff": "medium", "text": "int arr[5] = {1, 2, 3, 4, 5};\nint sum = 0;\nfor (int i = 0; i < 5; i++) {\n    sum += arr[i];\n}\ncout << \"Sum: \" << sum << endl;"},
    {"title": "Класс (C++)", "lang": "cpp", "diff": "hard", "text": "class Rectangle {\npublic:\n    int width, height;\n    Rectangle(int w, int h) {\n        width = w;\n        height = h;\n    }\n    int area() {\n        return width * height;\n    }\n};"},
    # ===== Русские тексты =====
    {"title": "Случайные слова 1", "lang": "russian", "diff": "easy", "text": "солнце дерево книга окно дорога река небо облако город школа ручка стол компьютер задача программа мышка экран клавиша монитор тетрадь"},
    {"title": "Случайные слова 2", "lang": "russian", "diff": "easy", "text": "алгоритм функция переменная цикл массив строка число условие класс объект метод модуль библиотека ошибка отладка компилятор"},
    {"title": "Случайные слова 3", "lang": "russian", "diff": "medium", "text": "программирование разработка приложение интерфейс архитектура оптимизация тестирование документация рефакторинг наследование полиморфизм инкапсуляция абстракция"},
    {"title": "А.С. Пушкин — Зимнее утро", "lang": "russian", "diff": "medium", "text": "Мороз и солнце; день чудесный! Ещё ты дремлешь, друг прелестный — Пора, красавица, проснись: Открой сомкнуты негой взоры Навстречу северной Авроры, Звездою севера явись!"},
    {"title": "А.С. Пушкин — Я вас любил", "lang": "russian", "diff": "medium", "text": "Я вас любил: любовь ещё, быть может, В душе моей угасла не совсем; Но пусть она вас больше не тревожит; Я не хочу печалить вас ничем."},
    {"title": "Л.Н. Толстой — Война и мир", "lang": "russian", "diff": "hard", "text": "Все счастливые семьи похожи друг на друга, каждая несчастливая семья несчастлива по-своему. Всё смешалось в доме Облонских. Жена узнала, что муж был в связи с бывшею в их доме француженкою-гувернанткой, и объявила мужу, что не может жить с ним в одном доме."},
    {"title": "М.Ю. Лермонтов — Парус", "lang": "russian", "diff": "easy", "text": "Белеет парус одинокий В тумане моря голубом! Что ищет он в стране далёкой? Что кинул он в краю родном?"},
    {"title": "А.П. Чехов — Каштанка", "lang": "russian", "diff": "medium", "text": "Молодая рыжая собака — помесь таксы с дворняжкой — очень похожая мордой на лисицу, бегала взад и вперёд по тротуару и беспокойно оглядывалась по сторонам."},
    {"title": "Случайные фразы (IT)", "lang": "russian", "diff": "easy", "text": "Написать код легко. Написать хороший код сложно. Компьютер делает то, что ты ему скажешь. Ошибка на экране не страшна. Страшна ошибка в логике."},
    {"title": "Случайные фразы (школа)", "lang": "russian", "diff": "easy", "text": "Ученик открыл тетрадь и начал решать задачу. Учитель объяснил новую тему на уроке. Дети вышли на перемену и побежали во двор. Звонок прозвенел, и все вернулись в класс."},
]

SEED_SQL_PROBLEMS = [
    {
        "title": "Сотрудники по убыванию зарплаты",
        "description": "## Задача\n\nВ таблице `employees` хранятся данные о сотрудниках компании.\n\n**Схема таблицы:**\n```\nemployees(id, name, department, salary)\n```\n\nНапиши SQL-запрос, который выводит **имя (name)** и **зарплату (salary)** всех сотрудников, отсортированных по убыванию зарплаты.",
        "difficulty": "easy",
        "topic": "SQL",
        "schema_sql": "CREATE TABLE employees (id INTEGER, name TEXT, department TEXT, salary INTEGER);\nINSERT INTO employees VALUES (1, 'Иван', 'IT', 80000);\nINSERT INTO employees VALUES (2, 'Мария', 'HR', 60000);\nINSERT INTO employees VALUES (3, 'Пётр', 'IT', 90000);\nINSERT INTO employees VALUES (4, 'Анна', 'Finance', 75000);\nINSERT INTO employees VALUES (5, 'Сергей', 'HR', 55000);",
        "starter_sql": "SELECT name, salary\nFROM employees\nORDER BY salary DESC;",
        "tests": [
            {"input": "", "output": "name | salary\n-------------\nПётр | 90000\nИван | 80000\nАнна | 75000\nМария | 60000\nСергей | 55000\n", "sample": True},
        ]
    },
    {
        "title": "Средняя зарплата по отделам",
        "description": "## Задача\n\nИспользуй таблицу `employees` и напиши запрос, который считает **среднюю зарплату** в каждом отделе.\n\nВыведи столбцы `department` и `avg_salary`, отсортировав результат по убыванию средней зарплаты.\n\n**Подсказка:** используй `GROUP BY` и агрегатную функцию `AVG()`.",
        "difficulty": "easy",
        "topic": "SQL",
        "schema_sql": "CREATE TABLE employees (id INTEGER, name TEXT, department TEXT, salary INTEGER);\nINSERT INTO employees VALUES (1, 'Иван', 'IT', 80000);\nINSERT INTO employees VALUES (2, 'Мария', 'HR', 60000);\nINSERT INTO employees VALUES (3, 'Пётр', 'IT', 90000);\nINSERT INTO employees VALUES (4, 'Анна', 'Finance', 75000);\nINSERT INTO employees VALUES (5, 'Сергей', 'HR', 55000);",
        "starter_sql": "SELECT department, AVG(salary) AS avg_salary\nFROM employees\nGROUP BY department\nORDER BY avg_salary DESC;",
        "tests": [
            {"input": "", "output": "department | avg_salary\n-----------------------\nIT | 85000.0\nFinance | 75000.0\nHR | 57500.0\n", "sample": True},
        ]
    },
    {
        "title": "Заказы клиентов",
        "description": "## Задача\n\nВ базе есть две таблицы:\n- `customers(id, name)` — клиенты\n- `orders(id, customer_id, amount)` — заказы\n\nНапиши запрос, который выводит **имя клиента (name)** и **количество его заказов (orders_count)**.\n\nВключи всех клиентов, даже тех, у кого нет заказов. Отсортируй по убыванию количества заказов.",
        "difficulty": "medium",
        "topic": "SQL",
        "schema_sql": "CREATE TABLE customers (id INTEGER, name TEXT);\nCREATE TABLE orders (id INTEGER, customer_id INTEGER, amount REAL);\nINSERT INTO customers VALUES (1, 'Алиса');\nINSERT INTO customers VALUES (2, 'Борис');\nINSERT INTO customers VALUES (3, 'Виктор');\nINSERT INTO orders VALUES (1, 1, 1500.0);\nINSERT INTO orders VALUES (2, 1, 2300.0);\nINSERT INTO orders VALUES (3, 2, 800.0);\nINSERT INTO orders VALUES (4, 1, 500.0);",
        "starter_sql": "SELECT c.name, COUNT(o.id) AS orders_count\nFROM customers c\nLEFT JOIN orders o ON c.id = o.customer_id\nGROUP BY c.id, c.name\nORDER BY orders_count DESC;",
        "tests": [
            {"input": "", "output": "name | orders_count\n-------------------\nАлиса | 3\nБорис | 1\nВиктор | 0\n", "sample": True},
        ]
    },
    {
        "title": "Товары дороже среднего",
        "description": "## Задача\n\nВ таблице `products(id, name, category, price)` хранится каталог товаров.\n\nНапиши запрос, который выводит **name** и **price** товаров, цена которых **выше средней** по всему каталогу.\n\nОтсортируй по убыванию цены.\n\n**Подсказка:** используй подзапрос `(SELECT AVG(price) FROM products)`.",
        "difficulty": "medium",
        "topic": "SQL",
        "schema_sql": "CREATE TABLE products (id INTEGER, name TEXT, category TEXT, price REAL);\nINSERT INTO products VALUES (1, 'Ноутбук', 'Электроника', 75000.0);\nINSERT INTO products VALUES (2, 'Мышь', 'Электроника', 1500.0);\nINSERT INTO products VALUES (3, 'Стол', 'Мебель', 25000.0);\nINSERT INTO products VALUES (4, 'Кресло', 'Мебель', 35000.0);\nINSERT INTO products VALUES (5, 'Монитор', 'Электроника', 45000.0);\nINSERT INTO products VALUES (6, 'Клавиатура', 'Электроника', 3000.0);",
        "starter_sql": "SELECT name, price\nFROM products\nWHERE price > (SELECT AVG(price) FROM products)\nORDER BY price DESC;",
        "tests": [
            {"input": "", "output": "name | price\n------------\nНоутбук | 75000.0\nМонитор | 45000.0\nКресло | 35000.0\n", "sample": True},
        ]
    },
    {
        "title": "Топ-3 клиента по сумме заказов",
        "description": "## Задача\n\nИспользуй таблицы `customers(id, name)` и `orders(id, customer_id, amount)`.\n\nНапиши запрос, который выводит **имя клиента** и **суммарную сумму его заказов (total)**, показывая только **топ-3 клиента** по убыванию суммы.\n\n**Подсказка:** используй `SUM()`, `GROUP BY` и `LIMIT`.",
        "difficulty": "medium",
        "topic": "SQL",
        "schema_sql": "CREATE TABLE customers (id INTEGER, name TEXT);\nCREATE TABLE orders (id INTEGER, customer_id INTEGER, amount REAL);\nINSERT INTO customers VALUES (1, 'Алиса');\nINSERT INTO customers VALUES (2, 'Борис');\nINSERT INTO customers VALUES (3, 'Виктор');\nINSERT INTO customers VALUES (4, 'Галина');\nINSERT INTO orders VALUES (1, 1, 1500.0);\nINSERT INTO orders VALUES (2, 1, 2300.0);\nINSERT INTO orders VALUES (3, 2, 8000.0);\nINSERT INTO orders VALUES (4, 3, 500.0);\nINSERT INTO orders VALUES (5, 4, 12000.0);\nINSERT INTO orders VALUES (6, 2, 4000.0);\nINSERT INTO orders VALUES (7, 3, 6000.0);",
        "starter_sql": "SELECT c.name, SUM(o.amount) AS total\nFROM customers c\nJOIN orders o ON c.id = o.customer_id\nGROUP BY c.id, c.name\nORDER BY total DESC\nLIMIT 3;",
        "tests": [
            {"input": "", "output": "name | total\n------------\nБорис | 12000.0\nГалина | 12000.0\nВиктор | 6500.0\n", "sample": True},
        ]
    },
]


def seed_db():
    """Seed the database with initial data (if empty)."""
    init_db()
    conn = get_conn()
    cur = conn.cursor()
    # Create admin account if not exists
    cur.execute("SELECT COUNT(*) FROM users WHERE username = 'admin'")
    if cur.fetchone()[0] == 0:
        admin_pw = hash_password("admin123")
        admin_token = secrets.token_hex(32)
        cur.execute(
            "INSERT INTO users (username, password_hash, is_admin, is_super_admin, token) VALUES (%s, %s, TRUE, TRUE, %s)",
            ("admin", admin_pw, admin_token)
        )
        conn.commit()
        print("Admin account created (login: admin, password: admin123)")
    else:
        # Ensure existing admin is super_admin
        cur.execute("UPDATE users SET is_super_admin = TRUE WHERE username = 'admin' AND is_super_admin = FALSE")
        conn.commit()
    cur.execute("SELECT COUNT(*) FROM problems WHERE NOT ('sql' = ANY(languages))")
    has_regular_problems = cur.fetchone()[0] > 0
    if has_regular_problems:
        print("Database already has regular problems, skipping seed.")
    else:
        for p in SEED_PROBLEMS:
            cur.execute(
                """INSERT INTO problems (title, description, difficulty, languages, starter_code_python, starter_code_cpp)
                   VALUES (%s, %s, %s, %s, %s, %s) RETURNING id""",
                (p["title"], p["description"], p["difficulty"], p["languages"],
                 p["starter_python"], p["starter_cpp"])
            )
            pid = cur.fetchone()[0]
            for t in p["tests"]:
                cur.execute(
                    "INSERT INTO test_cases (problem_id, input, expected_output, is_sample) VALUES (%s, %s, %s, %s)",
                    (pid, t["input"], t["output"], t["sample"])
                )
        for q in SEED_SPEED_QUESTIONS:
            cur.execute(
                """INSERT INTO speed_questions (question_type, language, question_text, code_snippet, options, correct_answer, difficulty)
                   VALUES (%s, %s, %s, %s, %s, %s, %s)""",
                (q["type"], q["lang"], q["text"], q["code"], q["options"], q["answer"], q["diff"])
            )
        for t in SEED_TYPING_TEXTS:
            cur.execute(
                "INSERT INTO typing_texts (title, language, code_text, difficulty) VALUES (%s, %s, %s, %s)",
                (t["title"], t["lang"], t["text"], t["diff"])
            )
        conn.commit()

    # Always seed SQL problems if none exist yet (runs independently of main seed)
    cur.execute("SELECT COUNT(*) FROM problems WHERE 'sql' = ANY(languages)")
    if cur.fetchone()[0] == 0:
        for p in SEED_SQL_PROBLEMS:
            cur.execute(
                """INSERT INTO problems (title, description, difficulty, languages, starter_code_python, starter_code_cpp, starter_code_sql, schema_sql, topic)
                   VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s) RETURNING id""",
                (p["title"], p["description"], p["difficulty"], ["sql"], "", "", p["starter_sql"], p["schema_sql"], p["topic"])
            )
            pid = cur.fetchone()[0]
            for t in p["tests"]:
                cur.execute(
                    "INSERT INTO test_cases (problem_id, input, expected_output, is_sample) VALUES (%s, %s, %s, %s)",
                    (pid, t["input"], t["output"], t["sample"])
                )
        conn.commit()
        print("SQL problems seeded!")

    # Seed built-in SQL schemas if none exist
    cur.execute("SELECT COUNT(*) FROM sql_schemas")
    if cur.fetchone()[0] == 0:
        builtin_schemas = [
            (
                "employees",
                "Сотрудники компании (id, name, department, salary)",
                "CREATE TABLE employees (id INTEGER, name TEXT, department TEXT, salary INTEGER);\n"
                "INSERT INTO employees VALUES (1, 'Иван', 'IT', 80000);\n"
                "INSERT INTO employees VALUES (2, 'Мария', 'HR', 60000);\n"
                "INSERT INTO employees VALUES (3, 'Пётр', 'IT', 90000);\n"
                "INSERT INTO employees VALUES (4, 'Анна', 'Finance', 75000);\n"
                "INSERT INTO employees VALUES (5, 'Сергей', 'HR', 55000);"
            ),
            (
                "customers_orders",
                "Клиенты и заказы (customers + orders)",
                "CREATE TABLE customers (id INTEGER, name TEXT);\n"
                "CREATE TABLE orders (id INTEGER, customer_id INTEGER, amount REAL);\n"
                "INSERT INTO customers VALUES (1, 'Алиса');\n"
                "INSERT INTO customers VALUES (2, 'Борис');\n"
                "INSERT INTO customers VALUES (3, 'Виктор');\n"
                "INSERT INTO orders VALUES (1, 1, 1500.0);\n"
                "INSERT INTO orders VALUES (2, 1, 2300.0);\n"
                "INSERT INTO orders VALUES (3, 2, 800.0);\n"
                "INSERT INTO orders VALUES (4, 1, 500.0);"
            ),
            (
                "products",
                "Каталог товаров (id, name, category, price)",
                "CREATE TABLE products (id INTEGER, name TEXT, category TEXT, price REAL);\n"
                "INSERT INTO products VALUES (1, 'Ноутбук', 'Электроника', 75000.0);\n"
                "INSERT INTO products VALUES (2, 'Монитор', 'Электроника', 45000.0);\n"
                "INSERT INTO products VALUES (3, 'Кресло', 'Мебель', 35000.0);\n"
                "INSERT INTO products VALUES (4, 'Стол', 'Мебель', 20000.0);\n"
                "INSERT INTO products VALUES (5, 'Мышь', 'Электроника', 3000.0);"
            ),
        ]
        cur.executemany(
            "INSERT INTO sql_schemas (name, description, schema_sql) VALUES (%s, %s, %s)",
            builtin_schemas
        )
        conn.commit()
        print("SQL schemas seeded!")

    cur.close()
    conn.close()
    print("Database seeded successfully!")


# ===== Code Execution =====
_MAX_OUTPUT = 65536  # 64 KB max stdout/stderr

def _set_resource_limits():
    """Applied in subprocess via preexec_fn to limit memory, processes and files.
    Failures are silently ignored — some container environments (e.g. Railway)
    restrict which limits can be raised/lowered."""
    MEM = 256 * 1024 * 1024  # 256 MB
    for limit, value in [
        (resource.RLIMIT_AS, (MEM, MEM)),
        (resource.RLIMIT_NPROC, (64, 64)),
        (resource.RLIMIT_NOFILE, (64, 64)),
    ]:
        try:
            resource.setrlimit(limit, value)
        except Exception:
            pass


def _normalize_run_result(result):
    """Ensure run result always has stdout/stderr/exit_code/compile_error fields."""
    if "error" in result and "stdout" not in result:
        result.setdefault("stdout", "")
        result.setdefault("stderr", result["error"])
        result.setdefault("exit_code", 1)
        result.setdefault("compile_error", "")
    return result


SUPPORTED_LANGUAGES = {
    "python": "Python",
    "cpp": "C++",
    "sql": "SQL",
    "javascript": "JavaScript",
    "java": "Java",
    "go": "Go",
    "c": "C",
    "rust": "Rust",
    "php": "PHP",
    "ruby": "Ruby",
}


def run_code(language, code, stdin="", schema_sql=""):
    if language == "python":
        return _normalize_run_result(_run_python(code, stdin))
    elif language == "cpp":
        return _normalize_run_result(_run_cpp(code, stdin))
    elif language == "sql":
        return _normalize_run_result(_run_sql(code, stdin, schema_sql))
    elif language == "javascript":
        return _normalize_run_result(_run_javascript(code, stdin))
    elif language == "java":
        return _normalize_run_result(_run_java(code, stdin))
    elif language == "go":
        return _normalize_run_result(_run_go(code, stdin))
    elif language == "c":
        return _normalize_run_result(_run_c(code, stdin))
    elif language == "rust":
        return _normalize_run_result(_run_rust(code, stdin))
    elif language == "php":
        return _normalize_run_result(_run_php(code, stdin))
    elif language == "ruby":
        return _normalize_run_result(_run_ruby(code, stdin))
    else:
        return _normalize_run_result({"error": f"Unsupported language: {language}"})


def _run_python(code, stdin=""):
    tmp = tempfile.NamedTemporaryFile(suffix=".py", mode="w", delete=False)
    try:
        tmp.write(code)
        tmp.close()
        t0 = time.monotonic()
        proc = subprocess.run(
            ["python3", tmp.name],
            input=stdin,
            capture_output=True,
            text=True,
            timeout=10,
            preexec_fn=_set_resource_limits,
        )
        elapsed_ms = int((time.monotonic() - t0) * 1000)
        return {
            "stdout": proc.stdout[:_MAX_OUTPUT],
            "stderr": proc.stderr[:_MAX_OUTPUT],
            "exit_code": proc.returncode,
            "compile_error": "",
            "time_ms": elapsed_ms,
        }
    except subprocess.TimeoutExpired:
        return {"error": "Time limit exceeded (10s)"}
    except Exception as e:
        return {"error": str(e)}
    finally:
        os.unlink(tmp.name)


def _run_cpp(code, stdin=""):
    src = tempfile.NamedTemporaryFile(suffix=".cpp", mode="w", delete=False)
    exe = src.name.replace(".cpp", "")
    try:
        src.write(code)
        src.close()
        compile_proc = subprocess.run(
            ["g++", "-o", exe, src.name, "-std=c++17"],
            capture_output=True,
            text=True,
            timeout=30,
        )
        if compile_proc.returncode != 0:
            return {
                "stdout": "",
                "stderr": "",
                "exit_code": compile_proc.returncode,
                "compile_error": compile_proc.stderr,
            }
        t0 = time.monotonic()
        run_proc = subprocess.run(
            [exe],
            input=stdin,
            capture_output=True,
            text=True,
            timeout=10,
            preexec_fn=_set_resource_limits,
        )
        elapsed_ms = int((time.monotonic() - t0) * 1000)
        return {
            "stdout": run_proc.stdout[:_MAX_OUTPUT],
            "stderr": run_proc.stderr[:_MAX_OUTPUT],
            "exit_code": run_proc.returncode,
            "compile_error": "",
            "time_ms": elapsed_ms,
        }
    except subprocess.TimeoutExpired:
        return {"error": "Time limit exceeded (10s)"}
    except Exception as e:
        return {"error": str(e)}
    finally:
        os.unlink(src.name)
        if os.path.exists(exe):
            os.unlink(exe)



def _run_javascript(code, stdin=""):
    tmp = tempfile.NamedTemporaryFile(suffix=".js", mode="w", delete=False)
    try:
        tmp.write(code)
        tmp.close()
        t0 = time.monotonic()
        proc = subprocess.run(
            ["node", tmp.name],
            input=stdin, capture_output=True, text=True,
            timeout=10, preexec_fn=_set_resource_limits,
        )
        elapsed_ms = int((time.monotonic() - t0) * 1000)
        return {"stdout": proc.stdout[:_MAX_OUTPUT], "stderr": proc.stderr[:_MAX_OUTPUT], "exit_code": proc.returncode, "compile_error": "", "time_ms": elapsed_ms}
    except subprocess.TimeoutExpired:
        return {"error": "Time limit exceeded (10s)"}
    except FileNotFoundError:
        return {"error": "JavaScript (Node.js) не установлен на сервере"}
    except Exception as e:
        return {"error": str(e)}
    finally:
        os.unlink(tmp.name)


def _run_java(code, stdin=""):
    import re as _re, shutil as _shutil
    tmpdir = tempfile.mkdtemp()
    try:
        match = _re.search(r'public\s+class\s+(\w+)', code)
        class_name = match.group(1) if match else "Main"
        src_path = os.path.join(tmpdir, f"{class_name}.java")
        with open(src_path, "w") as f:
            f.write(code)
        compile_proc = subprocess.run(
            ["javac", src_path],
            capture_output=True, text=True, timeout=30, cwd=tmpdir,
        )
        if compile_proc.returncode != 0:
            return {"stdout": "", "stderr": "", "exit_code": compile_proc.returncode, "compile_error": compile_proc.stderr}
        t0 = time.monotonic()
        run_proc = subprocess.run(
            ["java", "-cp", tmpdir, class_name],
            input=stdin, capture_output=True, text=True,
            timeout=10, preexec_fn=_set_resource_limits,
        )
        elapsed_ms = int((time.monotonic() - t0) * 1000)
        return {"stdout": run_proc.stdout[:_MAX_OUTPUT], "stderr": run_proc.stderr[:_MAX_OUTPUT], "exit_code": run_proc.returncode, "compile_error": "", "time_ms": elapsed_ms}
    except subprocess.TimeoutExpired:
        return {"error": "Time limit exceeded (10s)"}
    except FileNotFoundError:
        return {"error": "Java (JDK) не установлен на сервере"}
    except Exception as e:
        return {"error": str(e)}
    finally:
        import shutil as _shutil2
        _shutil2.rmtree(tmpdir, ignore_errors=True)


def _run_go(code, stdin=""):
    tmp = tempfile.NamedTemporaryFile(suffix=".go", mode="w", delete=False)
    try:
        tmp.write(code)
        tmp.close()
        t0 = time.monotonic()
        proc = subprocess.run(
            ["go", "run", tmp.name],
            input=stdin, capture_output=True, text=True,
            timeout=15, preexec_fn=_set_resource_limits,
        )
        elapsed_ms = int((time.monotonic() - t0) * 1000)
        if proc.returncode != 0 and not proc.stdout:
            return {"stdout": "", "stderr": "", "exit_code": proc.returncode, "compile_error": proc.stderr, "time_ms": elapsed_ms}
        return {"stdout": proc.stdout[:_MAX_OUTPUT], "stderr": proc.stderr[:_MAX_OUTPUT], "exit_code": proc.returncode, "compile_error": "", "time_ms": elapsed_ms}
    except subprocess.TimeoutExpired:
        return {"error": "Time limit exceeded (15s)"}
    except FileNotFoundError:
        return {"error": "Go не установлен на сервере"}
    except Exception as e:
        return {"error": str(e)}
    finally:
        os.unlink(tmp.name)


def _run_c(code, stdin=""):
    src = tempfile.NamedTemporaryFile(suffix=".c", mode="w", delete=False)
    exe = src.name[:-2]
    try:
        src.write(code)
        src.close()
        compile_proc = subprocess.run(
            ["gcc", "-o", exe, src.name, "-std=c11", "-lm"],
            capture_output=True, text=True, timeout=30,
        )
        if compile_proc.returncode != 0:
            return {"stdout": "", "stderr": "", "exit_code": compile_proc.returncode, "compile_error": compile_proc.stderr}
        t0 = time.monotonic()
        run_proc = subprocess.run(
            [exe], input=stdin, capture_output=True, text=True,
            timeout=10, preexec_fn=_set_resource_limits,
        )
        elapsed_ms = int((time.monotonic() - t0) * 1000)
        return {"stdout": run_proc.stdout[:_MAX_OUTPUT], "stderr": run_proc.stderr[:_MAX_OUTPUT], "exit_code": run_proc.returncode, "compile_error": "", "time_ms": elapsed_ms}
    except subprocess.TimeoutExpired:
        return {"error": "Time limit exceeded (10s)"}
    except FileNotFoundError:
        return {"error": "GCC (C compiler) не установлен на сервере"}
    except Exception as e:
        return {"error": str(e)}
    finally:
        os.unlink(src.name)
        if os.path.exists(exe):
            os.unlink(exe)


def _run_rust(code, stdin=""):
    src = tempfile.NamedTemporaryFile(suffix=".rs", mode="w", delete=False)
    exe = src.name[:-3]
    try:
        src.write(code)
        src.close()
        compile_proc = subprocess.run(
            ["rustc", "-o", exe, src.name],
            capture_output=True, text=True, timeout=60,
        )
        if compile_proc.returncode != 0:
            return {"stdout": "", "stderr": "", "exit_code": compile_proc.returncode, "compile_error": compile_proc.stderr}
        t0 = time.monotonic()
        run_proc = subprocess.run(
            [exe], input=stdin, capture_output=True, text=True,
            timeout=10, preexec_fn=_set_resource_limits,
        )
        elapsed_ms = int((time.monotonic() - t0) * 1000)
        return {"stdout": run_proc.stdout[:_MAX_OUTPUT], "stderr": run_proc.stderr[:_MAX_OUTPUT], "exit_code": run_proc.returncode, "compile_error": "", "time_ms": elapsed_ms}
    except subprocess.TimeoutExpired:
        return {"error": "Time limit exceeded (10s)"}
    except FileNotFoundError:
        return {"error": "Rust (rustc) не установлен на сервере"}
    except Exception as e:
        return {"error": str(e)}
    finally:
        os.unlink(src.name)
        if os.path.exists(exe):
            os.unlink(exe)


def _run_php(code, stdin=""):
    tmp = tempfile.NamedTemporaryFile(suffix=".php", mode="w", delete=False)
    try:
        if not code.strip().startswith('<?'):
            code = '<?php\n' + code
        tmp.write(code)
        tmp.close()
        t0 = time.monotonic()
        proc = subprocess.run(
            ["php", tmp.name],
            input=stdin, capture_output=True, text=True,
            timeout=10, preexec_fn=_set_resource_limits,
        )
        elapsed_ms = int((time.monotonic() - t0) * 1000)
        if proc.returncode != 0 and proc.stderr and not proc.stdout:
            return {"stdout": "", "stderr": "", "exit_code": proc.returncode, "compile_error": proc.stderr, "time_ms": elapsed_ms}
        return {"stdout": proc.stdout[:_MAX_OUTPUT], "stderr": proc.stderr[:_MAX_OUTPUT], "exit_code": proc.returncode, "compile_error": "", "time_ms": elapsed_ms}
    except subprocess.TimeoutExpired:
        return {"error": "Time limit exceeded (10s)"}
    except FileNotFoundError:
        return {"error": "PHP не установлен на сервере"}
    except Exception as e:
        return {"error": str(e)}
    finally:
        os.unlink(tmp.name)


def _run_ruby(code, stdin=""):
    tmp = tempfile.NamedTemporaryFile(suffix=".rb", mode="w", delete=False)
    try:
        tmp.write(code)
        tmp.close()
        t0 = time.monotonic()
        proc = subprocess.run(
            ["ruby", tmp.name],
            input=stdin, capture_output=True, text=True,
            timeout=10, preexec_fn=_set_resource_limits,
        )
        elapsed_ms = int((time.monotonic() - t0) * 1000)
        return {"stdout": proc.stdout[:_MAX_OUTPUT], "stderr": proc.stderr[:_MAX_OUTPUT], "exit_code": proc.returncode, "compile_error": "", "time_ms": elapsed_ms}
    except subprocess.TimeoutExpired:
        return {"error": "Time limit exceeded (10s)"}
    except FileNotFoundError:
        return {"error": "Ruby не установлен на сервере"}
    except Exception as e:
        return {"error": str(e)}
    finally:
        os.unlink(tmp.name)


def _build_schema_for_run(cur, schema_id, test_db_id):
    """Build combined schema_sql from schema structure + test DB INSERT data."""
    cur.execute("SELECT schema_sql FROM sql_schemas WHERE id=%s", (schema_id,))
    schema_row = cur.fetchone()
    schema_struct = (schema_row[0] or '') if schema_row else ''
    cur.execute("SELECT data_sql FROM sql_test_databases WHERE id=%s", (test_db_id,))
    db_row = cur.fetchone()
    data_sql = (db_row[0] or '') if db_row else ''
    return (schema_struct + '\n' + data_sql).strip()


def _generate_sql_test_cases(cur, schema_id, solution_sql):
    """Run solution_sql against every test DB of schema_id; return list of tc dicts."""
    cur.execute("SELECT schema_sql FROM sql_schemas WHERE id=%s", (schema_id,))
    schema_row = cur.fetchone()
    if not schema_row:
        return []
    schema_struct = schema_row[0] or ''
    cur.execute("SELECT id, data_sql FROM sql_test_databases WHERE schema_id=%s ORDER BY id", (schema_id,))
    test_dbs = cur.fetchall()
    test_cases = []
    for db_id, data_sql in test_dbs:
        combined = (schema_struct + '\n' + (data_sql or '')).strip()
        result = _run_sql(solution_sql, "", combined)
        expected = result.get("stdout", "").rstrip()
        test_cases.append({"input": "", "expected_output": expected, "is_sample": False, "test_db_id": db_id})
    return test_cases


def _run_sql(code, stdin="", schema_sql=""):
    """Run SQL using in-memory SQLite3."""
    try:
        conn = sqlite3.connect(':memory:')
        cur = conn.cursor()
        output_lines = []
        # First, execute schema setup (CREATE TABLE + INSERT)
        if schema_sql:
            for stmt in [s.strip() for s in schema_sql.split(';') if s.strip()]:
                try:
                    cur.execute(stmt)
                except sqlite3.Error as e:
                    conn.close()
                    return {'stdout': '', 'stderr': f'Schema error: {e}', 'exit_code': 1, 'compile_error': ''}
            conn.commit()
        # Then execute user code
        statements = [s.strip() for s in code.split(';') if s.strip()]
        for stmt in statements:
            try:
                cur.execute(stmt)
                if cur.description:
                    # SELECT-like: collect headers + rows
                    headers = [d[0] for d in cur.description]
                    rows = cur.fetchall()
                    output_lines.append(' | '.join(headers))
                    output_lines.append('-' * max(len(' | '.join(headers)), 1))
                    for row in rows:
                        output_lines.append(' | '.join(str(v) if v is not None else 'NULL' for v in row))
                else:
                    count = cur.rowcount
                    if count >= 0:
                        output_lines.append(f'{count} row(s) affected')
            except sqlite3.Error as e:
                conn.close()
                return {'stdout': '', 'stderr': str(e), 'exit_code': 1, 'compile_error': ''}
        conn.commit()
        conn.close()
        out = "\n".join(output_lines) + "\n" if output_lines else "(empty result)\n"
        return {'stdout': out, 'stderr': '', 'exit_code': 0, 'compile_error': ''}
    except Exception as e:
        return {'error': str(e)}

@app.route("/api/public-config")
def public_config():
    return jsonify({
        "telegram_bot_name": TELEGRAM_BOT_NAME,
        "telegram_bot_id": TELEGRAM_BOT_ID,
        "yandex_client_id": YANDEX_CLIENT_ID,
    })


# ===== Routes: Auth =====
TELEGRAM_BOT_TOKEN = os.environ.get("TELEGRAM_BOT_TOKEN", "").strip()
TELEGRAM_BOT_NAME = os.environ.get("TELEGRAM_BOT_NAME", "").strip().lstrip("@")
TELEGRAM_BOT_ID = TELEGRAM_BOT_TOKEN.split(":")[0] if TELEGRAM_BOT_TOKEN else ""
YANDEX_CLIENT_ID = os.environ.get("YANDEX_CLIENT_ID", "")
YANDEX_CLIENT_SECRET = os.environ.get("YANDEX_CLIENT_SECRET", "")
TRIAL_DAYS = 7


def _grant_trial(cur, uid, phone=None):
    """Give a new user a 7-day trial of education plan.

    If phone is provided, checks phone_used_trial table to prevent giving
    the trial to the same phone number more than once (cross-provider dedup).
    Returns True if trial was granted, False if blocked by phone deduplication.
    """
    import datetime as _dt
    if phone:
        cur.execute("SELECT 1 FROM phone_used_trial WHERE phone=%s", (phone,))
        if cur.fetchone():
            return False  # this phone already received a trial
        cur.execute(
            "INSERT INTO phone_used_trial (phone) VALUES (%s) ON CONFLICT DO NOTHING",
            (phone,)
        )
    trial_ends = _dt.datetime.utcnow() + _dt.timedelta(days=TRIAL_DAYS)
    cur.execute("UPDATE users SET subscription_plan='education', trial_ends_at=%s WHERE id=%s", (trial_ends, uid))
    cur.execute("DELETE FROM subscriptions WHERE user_id=%s", (uid,))
    cur.execute("INSERT INTO subscriptions (user_id, plan, expires_at) VALUES (%s, %s, %s)", (uid, 'education', trial_ends))
    return True


@app.route("/api/auth/register", methods=["POST"])
def register():
    ip = request.remote_addr or "unknown"
    if not _check_rate_limit(f"register:{ip}", max_requests=5, window_seconds=300):
        return jsonify({"error": "Слишком много попыток регистрации. Подождите 5 минут."}), 429
    data = request.json or {}
    username = (data.get("username") or "").strip()
    password = data.get("password") or ""
    if len(username) < 3 or len(password) < 4:
        return jsonify({"error": "Логин минимум 3 символа, пароль минимум 4 символа"}), 400
    conn = get_conn()
    cur = conn.cursor()
    cur.execute("SELECT id FROM users WHERE username = %s", (username,))
    if cur.fetchone():
        cur.close(); conn.close()
        return jsonify({"error": "Такой логин уже занят"}), 400
    pw_hash = hash_password(password)
    token = secrets.token_hex(32)
    cur.execute(
        "INSERT INTO users (username, password_hash, is_admin, token) VALUES (%s, %s, FALSE, %s) RETURNING id",
        (username, pw_hash, token)
    )
    uid = cur.fetchone()[0]
    conn.commit(); cur.close(); conn.close()
    return jsonify({"id": uid, "username": username, "is_admin": False, "is_super_admin": False, "token": token}), 201


@app.route("/api/auth/telegram", methods=["POST"])
def auth_telegram():
    """Verify Telegram Login Widget data and login/register user."""
    if not TELEGRAM_BOT_TOKEN:
        return jsonify({"error": "Telegram авторизация не настроена"}), 503
    import hmac as _hmac
    data = request.json or {}
    tg_hash = data.get("hash", "")
    check_data = {k: v for k, v in data.items() if k != "hash"}
    data_check_string = "\n".join(f"{k}={v}" for k, v in sorted(check_data.items()))
    secret_key = hashlib.sha256(TELEGRAM_BOT_TOKEN.encode()).digest()
    computed = _hmac.new(secret_key, data_check_string.encode(), hashlib.sha256).hexdigest()
    if computed != tg_hash:
        return jsonify({"error": "Неверная подпись Telegram"}), 401
    # Check timestamp (10 minutes)
    import time as _time
    if abs(_time.time() - int(data.get("auth_date", 0))) > 600:
        return jsonify({"error": "Данные устарели, войдите снова"}), 401
    tg_id = str(data.get("id", ""))
    tg_username = data.get("username") or data.get("first_name") or f"tg_{tg_id}"
    conn = get_conn()
    cur = conn.cursor()
    cur.execute("SELECT id, username, is_admin, is_super_admin, token FROM users WHERE telegram_id=%s", (tg_id,))
    row = cur.fetchone()
    if row:
        token = secrets.token_hex(32)
        cur.execute("UPDATE users SET token=%s WHERE id=%s", (token, row[0]))
        conn.commit(); cur.close(); conn.close()
        return jsonify({"id": row[0], "username": row[1], "is_admin": row[2], "is_super_admin": row[3], "token": token})
    # Register new user
    base_username = tg_username[:30]
    username = base_username
    suffix = 1
    while True:
        cur.execute("SELECT id FROM users WHERE username=%s", (username,))
        if not cur.fetchone(): break
        username = f"{base_username}_{suffix}"; suffix += 1
    token = secrets.token_hex(32)
    pw_hash = hash_password(secrets.token_hex(16))
    cur.execute(
        "INSERT INTO users (username, password_hash, is_admin, token, telegram_id) VALUES (%s,%s,FALSE,%s,%s) RETURNING id",
        (username, pw_hash, token, tg_id)
    )
    uid = cur.fetchone()[0]
    conn.commit(); cur.close(); conn.close()
    return jsonify({"id": uid, "username": username, "is_admin": False, "is_super_admin": False, "token": token}), 201


@app.route("/api/auth/telegram-token", methods=["GET"])
def telegram_token():
    """Generate a one-time Telegram login token (bot deep-link flow)."""
    if not TELEGRAM_BOT_NAME:
        return jsonify({"error": "Telegram авторизация не настроена"}), 503
    import datetime as _dt
    token = secrets.token_hex(16)
    expires_at = _dt.datetime.utcnow() + _dt.timedelta(minutes=5)
    conn = get_conn(); cur = conn.cursor()
    cur.execute(
        "INSERT INTO telegram_login_tokens (token, expires_at) VALUES (%s, %s)",
        (token, expires_at)
    )
    conn.commit(); cur.close(); conn.close()
    bot_link = f"https://t.me/{TELEGRAM_BOT_NAME}?start=login_{token}"
    return jsonify({"token": token, "bot_link": bot_link})


@app.route("/api/auth/telegram-check", methods=["GET"])
def telegram_check():
    """Poll to check if a Telegram login token has been verified."""
    token = request.args.get("token", "")
    if not token:
        return jsonify({"error": "Нет токена"}), 400
    conn = get_conn(); cur = conn.cursor()
    cur.execute(
        "SELECT tg_id, tg_username, used, expires_at FROM telegram_login_tokens WHERE token=%s",
        (token,)
    )
    row = cur.fetchone()
    if not row:
        cur.close(); conn.close()
        return jsonify({"error": "Токен не найден"}), 404
    tg_id, tg_username, used, expires_at = row
    import datetime as _dt
    if _dt.datetime.utcnow() > expires_at:
        cur.close(); conn.close()
        return jsonify({"error": "Токен устарел"}), 410
    if not tg_id:
        cur.close(); conn.close()
        return jsonify({"pending": True})
    # Token verified — find or create user
    cur.execute("SELECT id, username, is_admin, is_super_admin, token FROM users WHERE telegram_id=%s", (tg_id,))
    user_row = cur.fetchone()
    if user_row:
        new_session = secrets.token_hex(32)
        cur.execute("UPDATE users SET token=%s WHERE id=%s", (new_session, user_row[0]))
        cur.execute("DELETE FROM telegram_login_tokens WHERE token=%s", (token,))
        conn.commit(); cur.close(); conn.close()
        return jsonify({"id": user_row[0], "username": user_row[1], "is_admin": user_row[2], "is_super_admin": user_row[3], "token": new_session})
    # New user
    base_username = (tg_username or f"tg_{tg_id}")[:30]
    username = base_username; suffix = 1
    while True:
        cur.execute("SELECT id FROM users WHERE username=%s", (username,))
        if not cur.fetchone(): break
        username = f"{base_username}_{suffix}"; suffix += 1
    session_token = secrets.token_hex(32)
    pw_hash = hash_password(secrets.token_hex(16))
    cur.execute(
        "INSERT INTO users (username, password_hash, is_admin, token, telegram_id) VALUES (%s,%s,FALSE,%s,%s) RETURNING id",
        (username, pw_hash, session_token, tg_id)
    )
    uid = cur.fetchone()[0]
    cur.execute("DELETE FROM telegram_login_tokens WHERE token=%s", (token,))
    conn.commit(); cur.close(); conn.close()
    return jsonify({"id": uid, "username": username, "is_admin": False, "is_super_admin": False, "token": session_token}), 201


@app.route("/api/bot/webhook", methods=["POST"])
def bot_webhook():
    """Receive Telegram bot updates (webhook). Handle /start login_TOKEN."""
    if not TELEGRAM_BOT_TOKEN:
        return jsonify({"ok": False}), 403
    update = request.json or {}
    message = update.get("message") or update.get("edited_message")
    if not message:
        return jsonify({"ok": True})
    text = (message.get("text") or "").strip()
    chat_id = message.get("chat", {}).get("id")
    from_user = message.get("from", {})
    tg_id = str(from_user.get("id", ""))
    tg_username = from_user.get("username") or from_user.get("first_name") or f"tg_{tg_id}"
    if text.startswith("/start login_"):
        token = text[len("/start login_"):]
        conn = get_conn(); cur = conn.cursor()
        cur.execute(
            "UPDATE telegram_login_tokens SET tg_id=%s, tg_username=%s WHERE token=%s AND used=FALSE AND expires_at > NOW() AT TIME ZONE 'UTC' AND tg_id IS NULL",
            (tg_id, tg_username, token)
        )
        updated = cur.rowcount
        conn.commit(); cur.close(); conn.close()
        if updated:
            _send_telegram_message(chat_id, "Авторизация выполнена! Вернитесь на сайт.")
        else:
            _send_telegram_message(chat_id, "Ссылка недействительна или уже использована.")
    return jsonify({"ok": True})


def _send_telegram_message(chat_id, text):
    """Send a message via Telegram Bot API."""
    import urllib.request as _req, json as _json
    url = f"https://api.telegram.org/bot{TELEGRAM_BOT_TOKEN}/sendMessage"
    data = _json.dumps({"chat_id": chat_id, "text": text}).encode()
    try:
        req = _req.Request(url, data=data, headers={"Content-Type": "application/json"}, method="POST")
        _req.urlopen(req, timeout=5)
    except Exception:
        pass


def _register_telegram_webhook():
    """Register bot webhook with Telegram on startup.

    Uses BASE_URL or RAILWAY_PUBLIC_DOMAIN env var to build the webhook URL.
    Silently skips if no token or no public URL is configured.
    """
    if not TELEGRAM_BOT_TOKEN:
        return
    base_url = os.environ.get("BASE_URL", "").rstrip("/")
    if not base_url:
        domain = os.environ.get("RAILWAY_PUBLIC_DOMAIN", "")
        if domain:
            base_url = f"https://{domain}"
    if not base_url:
        return
    import urllib.request as _req, json as _json
    webhook_url = f"{base_url}/api/bot/webhook"
    api_url = f"https://api.telegram.org/bot{TELEGRAM_BOT_TOKEN}/setWebhook"
    data = _json.dumps({"url": webhook_url, "allowed_updates": ["message"]}).encode()
    try:
        req = _req.Request(api_url, data=data, headers={"Content-Type": "application/json"}, method="POST")
        resp = _req.urlopen(req, timeout=10)
        result = _json.loads(resp.read())
        if not result.get("ok"):
            app.logger.warning("Telegram setWebhook failed: %s", result)
    except Exception as e:
        app.logger.warning("Telegram setWebhook error: %s", e)


@app.route("/api/admin/telegram-webhook/setup", methods=["POST"])
def admin_setup_telegram_webhook():
    """Re-register Telegram webhook. Accepts optional JSON {"base_url": "https://..."}."""
    conn = get_conn()
    user = get_current_user(conn)
    conn.close()
    if not user or not user.get("is_super_admin"):
        return jsonify({"error": "Недостаточно прав"}), 403
    if not TELEGRAM_BOT_TOKEN:
        return jsonify({"error": "TELEGRAM_BOT_TOKEN не настроен"}), 503
    data = request.json or {}
    base_url = data.get("base_url", "").rstrip("/")
    if not base_url:
        base_url = os.environ.get("BASE_URL", "").rstrip("/")
    if not base_url:
        domain = os.environ.get("RAILWAY_PUBLIC_DOMAIN", "")
        if domain:
            base_url = f"https://{domain}"
    if not base_url:
        base_url = request.url_root.rstrip("/")
    import urllib.request as _req, json as _json
    webhook_url = f"{base_url}/api/bot/webhook"
    api_url = f"https://api.telegram.org/bot{TELEGRAM_BOT_TOKEN}/setWebhook"
    payload = _json.dumps({"url": webhook_url, "allowed_updates": ["message"]}).encode()
    try:
        req = _req.Request(api_url, data=payload, headers={"Content-Type": "application/json"}, method="POST")
        resp = _req.urlopen(req, timeout=10)
        result = _json.loads(resp.read())
        return jsonify({"ok": result.get("ok"), "description": result.get("description"), "webhook_url": webhook_url})
    except Exception as e:
        return jsonify({"error": str(e)}), 500


@app.route("/api/auth/yandex-callback", methods=["GET"])
def auth_yandex_callback():
    """Handle Yandex OAuth redirect callback."""
    if not YANDEX_CLIENT_ID or not YANDEX_CLIENT_SECRET:
        return redirect("/?auth_error=yandex_not_configured")
    import urllib.parse as _up
    code = request.args.get("code", "")
    error = request.args.get("error", "")
    if error or not code:
        return redirect("/?auth_error=yandex_denied")
    redirect_uri = request.url_root.rstrip("/") + "/api/auth/yandex-callback"
    token_data = _up.urlencode({
        "grant_type": "authorization_code",
        "code": code,
        "client_id": YANDEX_CLIENT_ID,
        "client_secret": YANDEX_CLIENT_SECRET,
        "redirect_uri": redirect_uri,
    }).encode()
    req = urllib.request.Request(
        "https://oauth.yandex.ru/token",
        data=token_data,
        headers={"Content-Type": "application/x-www-form-urlencoded"}
    )
    try:
        import json as _json
        with urllib.request.urlopen(req, timeout=10) as resp:
            token_resp = _json.loads(resp.read())
    except Exception:
        return redirect("/?auth_error=yandex_token")
    access_token = token_resp.get("access_token")
    if not access_token:
        return redirect("/?auth_error=yandex_token")
    info_req = urllib.request.Request(
        "https://login.yandex.ru/info?format=json",
        headers={"Authorization": f"OAuth {access_token}"}
    )
    try:
        with urllib.request.urlopen(info_req, timeout=10) as resp:
            yandex_user = _json.loads(resp.read())
    except Exception:
        return redirect("/?auth_error=yandex_profile")
    yandex_id = str(yandex_user.get("id", ""))
    yandex_login = yandex_user.get("login") or yandex_user.get("default_email", "").split("@")[0] or f"ya_{yandex_id}"
    # Extract phone number from Yandex profile
    yandex_phone = None
    default_phone = yandex_user.get("default_phone")
    if isinstance(default_phone, dict):
        yandex_phone = default_phone.get("number") or None
    conn = get_conn()
    cur = conn.cursor()
    cur.execute("SELECT id, token FROM users WHERE yandex_id=%s", (yandex_id,))
    row = cur.fetchone()
    if row:
        app_token = secrets.token_hex(32)
        # Update phone if we now have it and it wasn't stored before
        if yandex_phone:
            cur.execute("UPDATE users SET token=%s, phone_number=COALESCE(phone_number, %s) WHERE id=%s",
                        (app_token, yandex_phone, row[0]))
        else:
            cur.execute("UPDATE users SET token=%s WHERE id=%s", (app_token, row[0]))
        conn.commit(); cur.close(); conn.close()
    else:
        # Try account linking by phone number
        if yandex_phone:
            cur.execute("SELECT id, token FROM users WHERE phone_number=%s", (yandex_phone,))
            phone_row = cur.fetchone()
            if phone_row:
                # Link this Yandex account to existing user with same phone
                app_token = secrets.token_hex(32)
                cur.execute("UPDATE users SET token=%s, yandex_id=%s WHERE id=%s",
                            (app_token, yandex_id, phone_row[0]))
                conn.commit(); cur.close(); conn.close()
                return redirect(f"/?auth_token={app_token}")
        base_username = yandex_login[:30]
        username = base_username
        suffix = 1
        while True:
            cur.execute("SELECT id FROM users WHERE username=%s", (username,))
            if not cur.fetchone(): break
            username = f"{base_username}_{suffix}"; suffix += 1
        app_token = secrets.token_hex(32)
        pw_hash = hash_password(secrets.token_hex(16))
        cur.execute(
            "INSERT INTO users (username, password_hash, is_admin, token, yandex_id, phone_number) VALUES (%s,%s,FALSE,%s,%s,%s) RETURNING id",
            (username, pw_hash, app_token, yandex_id, yandex_phone)
        )
        uid = cur.fetchone()[0]
        conn.commit(); cur.close(); conn.close()
    return redirect(f"/?auth_token={app_token}")


@app.route("/api/auth/yandex", methods=["POST"])
def auth_yandex():
    """Exchange Yandex OAuth code for user token."""
    if not YANDEX_CLIENT_ID or not YANDEX_CLIENT_SECRET:
        return jsonify({"error": "Yandex авторизация не настроена"}), 503
    import urllib.parse as _up
    data = request.json or {}
    code = data.get("code", "")
    if not code:
        return jsonify({"error": "Нет кода авторизации"}), 400
    # Exchange code for access token
    token_data = _up.urlencode({
        "grant_type": "authorization_code",
        "code": code,
        "client_id": YANDEX_CLIENT_ID,
        "client_secret": YANDEX_CLIENT_SECRET,
    }).encode()
    req = urllib.request.Request(
        "https://oauth.yandex.ru/token",
        data=token_data,
        headers={"Content-Type": "application/x-www-form-urlencoded"}
    )
    try:
        import json as _json
        with urllib.request.urlopen(req, timeout=10) as resp:
            token_resp = _json.loads(resp.read())
    except Exception as e:
        return jsonify({"error": f"Ошибка получения токена: {str(e)}"}), 500
    access_token = token_resp.get("access_token")
    if not access_token:
        return jsonify({"error": "Не удалось получить токен Yandex"}), 400
    # Get user info
    info_req = urllib.request.Request(
        "https://login.yandex.ru/info?format=json",
        headers={"Authorization": f"OAuth {access_token}"}
    )
    try:
        with urllib.request.urlopen(info_req, timeout=10) as resp:
            yandex_user = _json.loads(resp.read())
    except Exception as e:
        return jsonify({"error": f"Ошибка получения профиля: {str(e)}"}), 500
    yandex_id = str(yandex_user.get("id", ""))
    yandex_login = yandex_user.get("login") or yandex_user.get("default_email", "").split("@")[0] or f"ya_{yandex_id}"
    # Extract phone number from Yandex profile
    yandex_phone = None
    default_phone = yandex_user.get("default_phone")
    if isinstance(default_phone, dict):
        yandex_phone = default_phone.get("number") or None
    conn = get_conn()
    cur = conn.cursor()
    cur.execute("SELECT id, username, is_admin, is_super_admin, token FROM users WHERE yandex_id=%s", (yandex_id,))
    row = cur.fetchone()
    if row:
        token = secrets.token_hex(32)
        # Update phone if we now have it and it wasn't stored before
        if yandex_phone:
            cur.execute("UPDATE users SET token=%s, phone_number=COALESCE(phone_number, %s) WHERE id=%s",
                        (token, yandex_phone, row[0]))
        else:
            cur.execute("UPDATE users SET token=%s WHERE id=%s", (token, row[0]))
        conn.commit(); cur.close(); conn.close()
        return jsonify({"id": row[0], "username": row[1], "is_admin": row[2], "is_super_admin": row[3], "token": token})
    # Try account linking by phone number
    if yandex_phone:
        cur.execute("SELECT id, username, is_admin, is_super_admin, token FROM users WHERE phone_number=%s", (yandex_phone,))
        phone_row = cur.fetchone()
        if phone_row:
            # Link this Yandex account to existing user with same phone
            token = secrets.token_hex(32)
            cur.execute("UPDATE users SET token=%s, yandex_id=%s WHERE id=%s",
                        (token, yandex_id, phone_row[0]))
            conn.commit(); cur.close(); conn.close()
            return jsonify({"id": phone_row[0], "username": phone_row[1], "is_admin": phone_row[2],
                            "is_super_admin": phone_row[3], "token": token, "account_linked": True})
    base_username = yandex_login[:30]
    username = base_username
    suffix = 1
    while True:
        cur.execute("SELECT id FROM users WHERE username=%s", (username,))
        if not cur.fetchone(): break
        username = f"{base_username}_{suffix}"; suffix += 1
    token = secrets.token_hex(32)
    pw_hash = hash_password(secrets.token_hex(16))
    cur.execute(
        "INSERT INTO users (username, password_hash, is_admin, token, yandex_id, phone_number) VALUES (%s,%s,FALSE,%s,%s,%s) RETURNING id",
        (username, pw_hash, token, yandex_id, yandex_phone)
    )
    uid = cur.fetchone()[0]
    conn.commit(); cur.close(); conn.close()
    return jsonify({"id": uid, "username": username, "is_admin": False, "is_super_admin": False, "token": token}), 201


@app.route("/api/auth/link-telegram", methods=["POST"])
def link_telegram_account():
    """Link a Telegram account to the currently authenticated user.

    Expects the same Telegram Login Widget payload as /api/auth/telegram.
    If the tg_id already belongs to another user, returns an error.
    """
    if not TELEGRAM_BOT_TOKEN:
        return jsonify({"error": "Telegram авторизация не настроена"}), 503
    conn = get_conn()
    user = get_current_user(conn)
    if not user:
        conn.close()
        return jsonify({"error": "Требуется авторизация"}), 401
    import hmac as _hmac
    data = request.json or {}
    tg_hash = data.get("hash", "")
    check_data = {k: v for k, v in data.items() if k != "hash"}
    data_check_string = "\n".join(f"{k}={v}" for k, v in sorted(check_data.items()))
    secret_key = hashlib.sha256(TELEGRAM_BOT_TOKEN.encode()).digest()
    computed = _hmac.new(secret_key, data_check_string.encode(), hashlib.sha256).hexdigest()
    if computed != tg_hash:
        conn.close()
        return jsonify({"error": "Неверная подпись Telegram"}), 401
    import time as _time
    if abs(_time.time() - int(data.get("auth_date", 0))) > 600:
        conn.close()
        return jsonify({"error": "Данные устарели, войдите снова"}), 401
    tg_id = str(data.get("id", ""))
    uid = user["id"]
    cur = conn.cursor()
    # Check if this tg_id already belongs to another user
    cur.execute("SELECT id FROM users WHERE telegram_id=%s AND id<>%s", (tg_id, uid))
    if cur.fetchone():
        cur.close(); conn.close()
        return jsonify({"error": "Этот Telegram аккаунт уже привязан к другому пользователю"}), 409
    cur.execute("UPDATE users SET telegram_id=%s WHERE id=%s", (tg_id, uid))
    conn.commit(); cur.close(); conn.close()
    return jsonify({"ok": True, "message": "Telegram аккаунт успешно привязан"})


@app.route("/api/auth/link-yandex", methods=["POST"])
def link_yandex_account():
    """Link a Yandex account to the currently authenticated user.

    Expects {"code": "<oauth_code>"}.
    If the yandex_id already belongs to another user, returns an error.
    """
    if not YANDEX_CLIENT_ID or not YANDEX_CLIENT_SECRET:
        return jsonify({"error": "Yandex авторизация не настроена"}), 503
    conn = get_conn()
    user = get_current_user(conn)
    if not user:
        conn.close()
        return jsonify({"error": "Требуется авторизация"}), 401
    import urllib.parse as _up, json as _json
    data = request.json or {}
    code = data.get("code", "")
    if not code:
        conn.close()
        return jsonify({"error": "Нет кода авторизации"}), 400
    token_data = _up.urlencode({
        "grant_type": "authorization_code",
        "code": code,
        "client_id": YANDEX_CLIENT_ID,
        "client_secret": YANDEX_CLIENT_SECRET,
    }).encode()
    req = urllib.request.Request(
        "https://oauth.yandex.ru/token",
        data=token_data,
        headers={"Content-Type": "application/x-www-form-urlencoded"}
    )
    try:
        with urllib.request.urlopen(req, timeout=10) as resp:
            token_resp = _json.loads(resp.read())
    except Exception as e:
        conn.close()
        return jsonify({"error": f"Ошибка получения токена: {str(e)}"}), 500
    access_token = token_resp.get("access_token")
    if not access_token:
        conn.close()
        return jsonify({"error": "Не удалось получить токен Yandex"}), 400
    info_req = urllib.request.Request(
        "https://login.yandex.ru/info?format=json",
        headers={"Authorization": f"OAuth {access_token}"}
    )
    try:
        with urllib.request.urlopen(info_req, timeout=10) as resp:
            yandex_user = _json.loads(resp.read())
    except Exception as e:
        conn.close()
        return jsonify({"error": f"Ошибка получения профиля: {str(e)}"}), 500
    yandex_id = str(yandex_user.get("id", ""))
    yandex_phone = None
    default_phone = yandex_user.get("default_phone")
    if isinstance(default_phone, dict):
        yandex_phone = default_phone.get("number") or None
    uid = user["id"]
    cur = conn.cursor()
    # Check if this yandex_id already belongs to another user
    cur.execute("SELECT id FROM users WHERE yandex_id=%s AND id<>%s", (yandex_id, uid))
    if cur.fetchone():
        cur.close(); conn.close()
        return jsonify({"error": "Этот Yandex аккаунт уже привязан к другому пользователю"}), 409
    # Update yandex_id and phone (preserve existing phone if set)
    cur.execute(
        "UPDATE users SET yandex_id=%s, phone_number=COALESCE(phone_number, %s) WHERE id=%s",
        (yandex_id, yandex_phone, uid)
    )
    conn.commit(); cur.close(); conn.close()
    return jsonify({"ok": True, "message": "Yandex аккаунт успешно привязан"})


@app.route("/api/auth/linked-accounts", methods=["GET"])
def get_linked_accounts():
    """Return which OAuth providers are linked to the current user."""
    conn = get_conn()
    user = get_current_user(conn)
    if not user:
        conn.close()
        return jsonify({"error": "Требуется авторизация"}), 401
    uid = user["id"]
    cur = conn.cursor()
    cur.execute("SELECT telegram_id, yandex_id, phone_number FROM users WHERE id=%s", (uid,))
    row = cur.fetchone()
    cur.close(); conn.close()
    if not row:
        return jsonify({"error": "Пользователь не найден"}), 404
    return jsonify({
        "telegram_linked": bool(row[0]),
        "yandex_linked": bool(row[1]),
        "phone_number": row[2],
    })


@app.route("/api/auth/login", methods=["POST"])
def login():
    ip = request.remote_addr or "unknown"
    if not _check_rate_limit(f"login:{ip}", max_requests=10, window_seconds=300):
        return jsonify({"error": "Слишком много попыток входа. Подождите 5 минут."}), 429
    data = request.json or {}
    username = (data.get("username") or "").strip()
    password = data.get("password") or ""
    conn = get_conn()
    cur = conn.cursor()
    cur.execute("SELECT id, username, password_hash, is_admin, is_super_admin FROM users WHERE username = %s", (username,))
    row = cur.fetchone()
    if not row or not check_password(password, row[2]):
        cur.close(); conn.close()
        return jsonify({"error": "Неверный логин или пароль"}), 401
    token = secrets.token_hex(32)
    cur.execute("UPDATE users SET token = %s WHERE id = %s", (token, row[0]))
    conn.commit(); cur.close(); conn.close()
    return jsonify({"id": row[0], "username": row[1], "is_admin": row[3], "is_super_admin": row[4], "token": token})


@app.route("/api/auth/me", methods=["GET"])
def me():
    import datetime as _dt
    conn = get_conn()
    user = get_current_user(conn)
    if not user:
        conn.close()
        return jsonify({"error": "Not authenticated"}), 401
    cur = conn.cursor()
    cur.execute("""
        SELECT u.trial_ends_at, u.bonus_balance, s.expires_at
        FROM users u
        LEFT JOIN subscriptions s ON s.user_id = u.id
        WHERE u.id=%s
        ORDER BY s.created_at DESC NULLS LAST
        LIMIT 1
    """, (user["id"],))
    row = cur.fetchone()
    cur.close(); conn.close()
    trial_ends_at = row[0] if row else None
    bonus_balance = row[1] if row else 0
    expires_at = row[2] if row else None
    is_trial = bool(trial_ends_at and trial_ends_at.replace(tzinfo=None) > _dt.datetime.utcnow())
    days_left = None
    if expires_at:
        delta = expires_at.replace(tzinfo=None) - _dt.datetime.utcnow()
        days_left = max(0, delta.days)
    trial_days_left = None
    if is_trial and trial_ends_at:
        delta = trial_ends_at.replace(tzinfo=None) - _dt.datetime.utcnow()
        trial_days_left = max(0, delta.days)
    user["is_trial"] = is_trial
    user["trial_days_left"] = trial_days_left
    user["days_left"] = days_left
    user["bonus_balance"] = bonus_balance or 0
    return jsonify(user)


# ===== Routes: Pages =====
@app.route("/")
def index():
    return send_from_directory(BASE_DIR, "index.html")


@app.route("/interview/<token>")
def interview_candidate_page(token):
    return send_from_directory(BASE_DIR, "index.html")


@app.route("/join")
@app.route("/join/<code>")
def quiz_join_page(code=None):
    return send_from_directory(BASE_DIR, "index.html")


@app.route("/quiz/<int:qid>")
def quiz_direct_page(qid):
    return send_from_directory(BASE_DIR, "index.html")


@app.route("/logo.png")
def logo():
    return send_from_directory(BASE_DIR, "logo 1.png")


# ===== Routes: Problems API =====
@app.route("/api/problems", methods=["GET"])
def list_problems():
    conn = get_conn()
    cur = conn.cursor()
    difficulty = request.args.get("difficulty")
    language = request.args.get("language")
    topic = request.args.get("topic")
    query = """SELECT p.id, p.title, p.description, p.difficulty, p.languages, p.created_at, p.topic,
        COUNT(DISTINCT s.id) AS total_submissions,
        COUNT(DISTINCT CASE WHEN s.status='accepted' THEN s.id END) AS accepted_submissions
        FROM problems p
        LEFT JOIN submissions s ON s.problem_id = p.id"""
    conditions, params = [], []
    if difficulty:
        conditions.append("p.difficulty = %s")
        params.append(difficulty)
    if language:
        conditions.append("%s = ANY(p.languages)")
        params.append(language)
    if topic:
        conditions.append("p.topic = %s")
        params.append(topic)
    if conditions:
        query += " WHERE " + " AND ".join(conditions)
    query += " GROUP BY p.id ORDER BY p.id"
    cur.execute(query, params)
    rows = cur.fetchall()
    problems = []
    for r in rows:
        total = r[7] or 0
        accepted = r[8] or 0
        acceptance_rate = round(accepted / total * 100, 1) if total > 0 else None
        problems.append({"id": r[0], "title": r[1], "description": r[2], "difficulty": r[3], "languages": r[4], "created_at": r[5].isoformat() if r[5] else None, "topic": r[6] or "", "total_submissions": total, "accepted_submissions": accepted, "acceptance_rate": acceptance_rate})
    cur.close()
    conn.close()
    return jsonify(problems)


@app.route("/api/problems/<int:pid>", methods=["GET"])
def get_problem(pid):
    conn = get_conn()
    cur = conn.cursor()
    cur.execute("SELECT id, title, description, difficulty, languages, starter_code_python, starter_code_cpp, topic, schema_sql, starter_code_sql, schema_id, solution_sql, starter_codes FROM problems WHERE id=%s", (pid,))
    r = cur.fetchone()
    if not r:
        cur.close(); conn.close()
        return jsonify({"error": "Not found"}), 404
    cur.execute("SELECT id, input, expected_output, is_sample, test_db_id FROM test_cases WHERE problem_id=%s ORDER BY id", (pid,))
    tests = [{"id": t[0], "input": t[1], "expected_output": t[2], "is_sample": t[3], "test_db_id": t[4]} for t in cur.fetchall()]
    schema_sql = r[8] or ""
    schema_id = r[10]
    schema_description = ""
    if schema_id:
        cur.execute("SELECT schema_sql, description FROM sql_schemas WHERE id=%s", (schema_id,))
        schema_row = cur.fetchone()
        if schema_row:
            if not schema_sql:
                schema_sql = schema_row[0] or ""
            schema_description = schema_row[1] or ""
    problem = {"id": r[0], "title": r[1], "description": r[2], "difficulty": r[3], "languages": r[4], "starter_code_python": r[5], "starter_code_cpp": r[6], "topic": r[7] or "", "schema_sql": schema_sql, "starter_code_sql": r[9] or "", "schema_id": schema_id, "solution_sql": r[11] or "", "schema_description": schema_description, "test_cases": tests, "starter_codes": r[12] or {}}
    cur.close(); conn.close()
    return jsonify(problem)


@app.route("/api/problems", methods=["POST"])
def create_problem():
    conn, user = require_admin()
    if not conn:
        return jsonify({"error": "Только для администратора"}), 403
    data = request.json
    cur = conn.cursor()
    schema_id = data.get("schema_id") or None
    solution_sql = data.get("solution_sql", "")
    starter_codes = data.get("starter_codes") or {}
    cur.execute("""INSERT INTO problems (title, description, difficulty, languages, starter_code_python, starter_code_cpp, topic, schema_sql, starter_code_sql, schema_id, solution_sql, starter_codes) VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s) RETURNING id""",
        (data["title"], data["description"], data.get("difficulty", "easy"), data.get("languages", ["python", "cpp"]), data.get("starter_code_python", ""), data.get("starter_code_cpp", ""), data.get("topic", ""), data.get("schema_sql", ""), data.get("starter_code_sql", ""), schema_id, solution_sql, json.dumps(starter_codes)))
    pid = cur.fetchone()[0]
    # If schema_id + solution_sql provided, auto-generate test cases from test databases
    if schema_id and solution_sql:
        test_cases = _generate_sql_test_cases(cur, schema_id, solution_sql)
        for tc in test_cases:
            cur.execute("INSERT INTO test_cases (problem_id, input, expected_output, is_sample, test_db_id) VALUES (%s, %s, %s, %s, %s)", (pid, tc["input"], tc["expected_output"], tc["is_sample"], tc["test_db_id"]))
    else:
        for tc in data.get("test_cases", []):
            cur.execute("INSERT INTO test_cases (problem_id, input, expected_output, is_sample) VALUES (%s, %s, %s, %s)", (pid, tc["input"], tc["expected_output"], tc.get("is_sample", False)))
    conn.commit(); cur.close(); conn.close()
    return jsonify({"id": pid}), 201


@app.route("/api/problems/<int:pid>", methods=["PUT"])
def update_problem(pid):
    conn, user = require_admin()
    if not conn:
        return jsonify({"error": "Только для администратора"}), 403
    data = request.json
    cur = conn.cursor()
    schema_id = data.get("schema_id") or None
    solution_sql = data.get("solution_sql", "")
    starter_codes = data.get("starter_codes") or {}
    cur.execute("""UPDATE problems SET title=%s, description=%s, difficulty=%s, languages=%s, starter_code_python=%s, starter_code_cpp=%s, topic=%s, schema_sql=%s, starter_code_sql=%s, schema_id=%s, solution_sql=%s, starter_codes=%s WHERE id=%s""",
        (data["title"], data["description"], data.get("difficulty", "easy"), data.get("languages", ["python", "cpp"]), data.get("starter_code_python", ""), data.get("starter_code_cpp", ""), data.get("topic", ""), data.get("schema_sql", ""), data.get("starter_code_sql", ""), schema_id, solution_sql, json.dumps(starter_codes), pid))
    # Only replace test cases if new ones are explicitly provided
    if schema_id and solution_sql:
        cur.execute("DELETE FROM test_cases WHERE problem_id=%s", (pid,))
        test_cases = _generate_sql_test_cases(cur, schema_id, solution_sql)
        for tc in test_cases:
            cur.execute("INSERT INTO test_cases (problem_id, input, expected_output, is_sample, test_db_id) VALUES (%s, %s, %s, %s, %s)", (pid, tc["input"], tc["expected_output"], tc["is_sample"], tc["test_db_id"]))
    elif "test_cases" in data:
        new_cases = data["test_cases"]
        if new_cases:  # Only replace if non-empty list provided
            cur.execute("DELETE FROM test_cases WHERE problem_id=%s", (pid,))
            for tc in new_cases:
                cur.execute("INSERT INTO test_cases (problem_id, input, expected_output, is_sample) VALUES (%s, %s, %s, %s)", (pid, tc["input"], tc["expected_output"], tc.get("is_sample", False)))
    # else: test_cases not in request body → keep existing test cases
    conn.commit(); cur.close(); conn.close()
    return jsonify({"ok": True})


@app.route("/api/problems/topics", methods=["GET"])
def list_topics():
    conn = get_conn()
    cur = conn.cursor()
    cur.execute("SELECT DISTINCT topic FROM problems WHERE topic IS NOT NULL AND topic <> '' ORDER BY topic")
    topics = [r[0] for r in cur.fetchall()]
    cur.close(); conn.close()
    return jsonify(topics)


@app.route("/api/problems/<int:pid>", methods=["DELETE"])
def delete_problem(pid):
    conn, user = require_admin()
    if not conn:
        return jsonify({"error": "Только для администратора"}), 403
    cur = conn.cursor()
    cur.execute("DELETE FROM problems WHERE id=%s", (pid,))
    conn.commit(); cur.close(); conn.close()
    return jsonify({"ok": True})


# ===== Routes: Code Execution =====
@app.route("/api/run", methods=["POST"])
def run_code_endpoint():
    conn = get_conn()
    user = get_current_user(conn)
    conn.close()
    ip = request.remote_addr or "unknown"
    # Allow guests to run code with stricter IP-based rate limiting
    rate_key = f"run:{user['id']}" if user else f"run_ip:{ip}"
    max_req = 15 if user else 5
    if not _check_rate_limit(rate_key, max_requests=max_req, window_seconds=60):
        return jsonify({"error": "Слишком много запросов. Подождите минуту."}), 429
    data = request.json or {}
    code = data.get("code", "")
    stdin = data.get("stdin", "")
    if len(code) > 65536:
        return jsonify({"error": "Код слишком большой (максимум 64 КБ)"}), 400
    if len(stdin) > 16384:
        return jsonify({"error": "Входные данные слишком большие (максимум 16 КБ)"}), 400
    schema_sql = data.get("schema_sql", "")
    language = data.get("language", "")
    if not language:
        return jsonify({"error": "Не указан язык программирования"}), 400
    if language == "sql" and data.get("problem_id"):
        conn2 = get_conn()
        cur2 = conn2.cursor()
        try:
            cur2.execute("SELECT schema_id FROM problems WHERE id=%s", (data["problem_id"],))
            prob_row = cur2.fetchone()
            if prob_row and prob_row[0]:
                sid = prob_row[0]
                # First try: sample test case with test_db_id
                cur2.execute("SELECT test_db_id FROM test_cases WHERE problem_id=%s AND is_sample=true AND test_db_id IS NOT NULL ORDER BY id LIMIT 1", (data["problem_id"],))
                sample_row = cur2.fetchone()
                if sample_row and sample_row[0]:
                    schema_sql = _build_schema_for_run(cur2, sid, sample_row[0])
                else:
                    # Fallback: any test case with test_db_id for this problem
                    cur2.execute("SELECT test_db_id FROM test_cases WHERE problem_id=%s AND test_db_id IS NOT NULL ORDER BY id LIMIT 1", (data["problem_id"],))
                    any_row = cur2.fetchone()
                    if any_row and any_row[0]:
                        schema_sql = _build_schema_for_run(cur2, sid, any_row[0])
                    else:
                        # Fallback: first test DB of the schema
                        cur2.execute("SELECT id FROM sql_test_databases WHERE schema_id=%s ORDER BY id LIMIT 1", (sid,))
                        db_row = cur2.fetchone()
                        if db_row:
                            schema_sql = _build_schema_for_run(cur2, sid, db_row[0])
        finally:
            cur2.close(); conn2.close()
    result = run_code(language, code, stdin, schema_sql)
    return jsonify(result)


@app.route("/api/problems/<int:pid>/submissions", methods=["GET"])
def get_problem_submissions(pid):
    conn = get_conn()
    user = get_current_user(conn)
    if not user:
        conn.close()
        return jsonify({"error": "Требуется авторизация"}), 401
    cur = conn.cursor()
    cur.execute("""
        SELECT id, language, status, created_at, results
        FROM submissions
        WHERE user_id=%s AND problem_id=%s
        ORDER BY created_at DESC
        LIMIT 20
    """, (user["id"], pid))
    rows = cur.fetchall()
    cur.close(); conn.close()
    subs = []
    for r in rows:
        results = r[4]
        if isinstance(results, str):
            try:
                results = json.loads(results)
            except Exception:
                results = []
        passed = sum(1 for t in (results or []) if t.get("passed"))
        total = len(results or [])
        subs.append({
            "id": r[0],
            "language": r[1],
            "status": r[2],
            "created_at": str(r[3]),
            "passed": passed,
            "total": total,
        })
    return jsonify(subs)


@app.route("/api/submit", methods=["POST"])
def submit_solution():
    conn = get_conn()
    user = get_current_user(conn)
    if not user:
        conn.close()
        return jsonify({"error": "Требуется авторизация"}), 401
    if not _check_rate_limit(f"submit:{user['id']}", max_requests=20, window_seconds=60):
        conn.close()
        return jsonify({"error": "Слишком много отправок. Подождите минуту."}), 429
    data = request.json or {}
    pid, language, code = data.get("problem_id"), data.get("language"), data.get("code", "")
    if not pid or not language:
        conn.close()
        return jsonify({"error": "Неверные данные"}), 400
    if len(code) > 65536:
        conn.close()
        return jsonify({"error": "Код слишком большой (максимум 64 КБ)"}), 400
    user_id = user["id"]
    cur = conn.cursor()
    cur.execute("SELECT COUNT(*) FROM submissions WHERE user_id=%s AND problem_id=%s AND status='accepted'", (user_id, pid))
    already_solved_before = cur.fetchone()[0]
    cur.execute("SELECT schema_sql, schema_id FROM problems WHERE id=%s", (pid,))
    prob_row = cur.fetchone()
    base_schema_sql = (prob_row[0] or "") if prob_row else ""
    prob_schema_id = prob_row[1] if prob_row else None
    cur.execute("SELECT id, input, expected_output, test_db_id FROM test_cases WHERE problem_id=%s ORDER BY id", (pid,))
    test_cases = cur.fetchall()
    results, all_passed = [], True
    for tc in test_cases:
        tc_id, tc_input, expected, test_db_id = tc
        if test_db_id and prob_schema_id:
            schema_sql = _build_schema_for_run(cur, prob_schema_id, test_db_id)
        else:
            schema_sql = base_schema_sql
        result = run_code(language, code, tc_input, schema_sql)
        actual = result.get("stdout", "").rstrip()
        expected_clean = expected.rstrip()
        passed = actual == expected_clean and result.get("exit_code") == 0
        if not passed: all_passed = False
        results.append({"test_id": tc_id, "passed": passed, "input": tc_input, "expected": expected_clean, "actual": actual, "stderr": result.get("stderr", ""), "compile_error": result.get("compile_error", ""), "time_ms": result.get("time_ms")})
    status = "accepted" if all_passed else "wrong_answer"
    cur.execute("INSERT INTO submissions (problem_id, language, code, status, results, user_id) VALUES (%s, %s, %s, %s, %s, %s) RETURNING id", (pid, language, code, status, json.dumps(results), user_id))
    sub_id = cur.fetchone()[0]
    conn.commit()
    # Gamification: update score + streak + check achievements if accepted
    if all_passed and not already_solved_before:
        import datetime
        today = datetime.date.today()
        # difficulty points (only on first accepted solve)
        diff_points = {'easy': 10, 'medium': 20, 'hard': 30}
        cur2 = conn.cursor()
        cur2.execute("SELECT difficulty FROM problems WHERE id=%s", (pid,))
        prob_diff_row = cur2.fetchone()
        pts = diff_points.get((prob_diff_row[0] if prob_diff_row else 'easy'), 10)
        pts += 5  # first solve bonus
        # Monthly score
        y, m = today.year, today.month
        cur2.execute("""
            INSERT INTO monthly_scores (user_id, year, month, score)
            VALUES (%s, %s, %s, %s)
            ON CONFLICT (user_id, year, month) DO UPDATE SET score = monthly_scores.score + EXCLUDED.score
        """, (user_id, y, m, pts))
        # Streak
        cur2.execute("SELECT current_streak, max_streak, last_activity_date FROM user_streaks WHERE user_id=%s FOR UPDATE", (user_id,))
        streak_row = cur2.fetchone()
        if streak_row:
            cur_streak, max_streak, last_date = streak_row
            if last_date is None or last_date < today:
                yesterday = today - datetime.timedelta(days=1)
                new_streak = (cur_streak + 1) if last_date == yesterday else 1
                new_max = max(max_streak, new_streak)
                cur2.execute("UPDATE user_streaks SET current_streak=%s, max_streak=%s, last_activity_date=%s WHERE user_id=%s",
                             (new_streak, new_max, today, user_id))
        else:
            cur2.execute("INSERT INTO user_streaks (user_id, current_streak, max_streak, last_activity_date) VALUES (%s, 1, 1, %s)",
                         (user_id, today))
        # Achievements
        def unlock(atype):
            try:
                cur2.execute("INSERT INTO achievements (user_id, achievement_type) VALUES (%s, %s) ON CONFLICT DO NOTHING", (user_id, atype))
            except Exception:
                pass
        cur2.execute("SELECT COUNT(DISTINCT problem_id) FROM submissions WHERE user_id=%s AND status='accepted'", (user_id,))
        total_solved = cur2.fetchone()[0]
        if total_solved >= 1: unlock('first_solve')
        if total_solved >= 10: unlock('solved_10')
        if total_solved >= 50: unlock('solved_50')
        cur2.execute("SELECT current_streak FROM user_streaks WHERE user_id=%s", (user_id,))
        s_row = cur2.fetchone()
        if s_row:
            if s_row[0] >= 7: unlock('streak_7')
            if s_row[0] >= 30: unlock('streak_30')
        cur2.close()
    conn.commit()
    cur.close(); conn.close()
    return jsonify({"id": sub_id, "status": status, "results": results})


# ===== Routes: Saved Code =====
@app.route("/api/problems/<int:pid>/saved-code", methods=["GET"])
def get_saved_code(pid):
    conn = get_conn()
    user = get_current_user(conn)
    if not user:
        conn.close()
        return jsonify({"code": None})
    language = request.args.get("language", "python")
    cur = conn.cursor()
    cur.execute(
        "SELECT code FROM saved_code WHERE user_id = %s AND problem_id = %s AND language = %s",
        (user["id"], pid, language)
    )
    row = cur.fetchone()
    cur.close()
    conn.close()
    return jsonify({"code": row[0] if row else None})


@app.route("/api/problems/<int:pid>/saved-code", methods=["POST"])
def save_code(pid):
    conn = get_conn()
    user = get_current_user(conn)
    if not user:
        conn.close()
        return jsonify({"error": "Not authenticated"}), 401
    data = request.json or {}
    language = data.get("language", "python")
    code = data.get("code", "")
    cur = conn.cursor()
    cur.execute("""
        INSERT INTO saved_code (user_id, problem_id, language, code, updated_at)
        VALUES (%s, %s, %s, %s, NOW())
        ON CONFLICT (user_id, problem_id, language)
        DO UPDATE SET code = EXCLUDED.code, updated_at = NOW()
    """, (user["id"], pid, language, code))
    conn.commit()
    cur.close()
    conn.close()
    return jsonify({"ok": True})


# ===== Routes: Profile =====
@app.route("/api/profile", methods=["GET"])
def get_profile():
    conn = get_conn()
    user = get_current_user(conn)
    if not user:
        conn.close()
        return jsonify({"error": "Not authenticated"}), 401
    cur = conn.cursor()
    cur.execute("""
        SELECT p.id, p.title, p.difficulty FROM problems p
        WHERE p.id IN (SELECT DISTINCT problem_id FROM submissions WHERE user_id = %s AND status = 'accepted')
        ORDER BY p.id
    """, (user["id"],))
    solved_problems = [{"id": r[0], "title": r[1], "difficulty": r[2]} for r in cur.fetchall()]
    cur.execute("""
        SELECT p.id, p.title, p.difficulty FROM problems p
        WHERE p.id IN (SELECT DISTINCT problem_id FROM submissions WHERE user_id = %s)
          AND p.id NOT IN (SELECT DISTINCT problem_id FROM submissions WHERE user_id = %s AND status = 'accepted')
        ORDER BY p.id
    """, (user["id"], user["id"]))
    attempted_problems = [{"id": r[0], "title": r[1], "difficulty": r[2]} for r in cur.fetchall()]
    cur.execute("SELECT COUNT(*) FROM submissions WHERE user_id = %s", (user["id"],))
    total_submissions = cur.fetchone()[0]
    cur.execute("SELECT COUNT(*) FROM problems", ())
    total_problems = cur.fetchone()[0]
    solved_by_diff = {"easy": 0, "medium": 0, "hard": 0}
    for p in solved_problems:
        if p["difficulty"] in solved_by_diff:
            solved_by_diff[p["difficulty"]] += 1
    cur.execute("SELECT bonus_balance FROM users WHERE id=%s", (user["id"],))
    bonus_row = cur.fetchone()
    bonus_balance = bonus_row[0] if bonus_row else 0
    import datetime as _dt
    cur.execute("""
        SELECT u.subscription_plan, s.expires_at
        FROM users u
        LEFT JOIN subscriptions s ON s.user_id = u.id
        WHERE u.id=%s
        ORDER BY s.created_at DESC NULLS LAST
        LIMIT 1
    """, (user["id"],))
    sub_row = cur.fetchone()
    subscription_plan = sub_row[0] if sub_row else "free"
    expires_at = sub_row[1] if sub_row else None
    days_left = None
    if expires_at:
        delta = expires_at.replace(tzinfo=None) - _dt.datetime.utcnow()
        days_left = max(0, delta.days)
    cur.close()
    conn.close()
    return jsonify({
        "username": user["username"],
        "is_admin": user["is_admin"],
        "solved": len(solved_problems),
        "attempted": len(attempted_problems),
        "total_submissions": total_submissions,
        "total_problems": total_problems,
        "solved_problems": solved_problems,
        "attempted_problems": attempted_problems,
        "solved_by_difficulty": solved_by_diff,
        "bonus_balance": bonus_balance,
        "subscription_plan": subscription_plan,
        "subscription_days_left": days_left,
    })


# ===== Routes: Progress =====
@app.route("/api/progress", methods=["GET"])
def get_progress():
    conn = get_conn()
    user = get_current_user(conn)
    if not user:
        conn.close()
        return jsonify({"solved": [], "attempted": []})
    cur = conn.cursor()
    cur.execute(
        "SELECT DISTINCT problem_id FROM submissions WHERE user_id = %s AND status = 'accepted'",
        (user["id"],)
    )
    solved = [r[0] for r in cur.fetchall()]
    cur.execute(
        """SELECT DISTINCT problem_id FROM submissions
           WHERE user_id = %s AND problem_id NOT IN (
               SELECT problem_id FROM submissions WHERE user_id = %s AND status = 'accepted'
           )""",
        (user["id"], user["id"])
    )
    attempted = [r[0] for r in cur.fetchall()]
    cur.close()
    conn.close()
    return jsonify({"solved": solved, "attempted": attempted})


# ===== Routes: Speed Questions =====
@app.route("/api/speed/questions", methods=["GET"])
def get_speed_questions():
    language = request.args.get("language", "python")
    difficulty = request.args.get("difficulty", "all")
    limit = request.args.get("limit", 10, type=int)
    conn = get_conn()
    cur = conn.cursor()
    if difficulty and difficulty != "all":
        cur.execute("""SELECT id, question_type, language, question_text, code_snippet, options, correct_answer, difficulty FROM speed_questions WHERE language=%s AND difficulty=%s ORDER BY RANDOM() LIMIT %s""", (language, difficulty, limit))
    else:
        cur.execute("""SELECT id, question_type, language, question_text, code_snippet, options, correct_answer, difficulty FROM speed_questions WHERE language=%s ORDER BY RANDOM() LIMIT %s""", (language, limit))
    rows = cur.fetchall()
    questions = [{"id": r[0], "question_type": r[1], "language": r[2], "question_text": r[3], "code_snippet": r[4], "options": r[5], "correct_answer": r[6], "difficulty": r[7]} for r in rows]
    cur.close(); conn.close()
    return jsonify(questions)


@app.route("/api/speed/questions", methods=["POST"])
def create_speed_question():
    conn, user = require_admin()
    if not conn:
        return jsonify({"error": "Только для администратора"}), 403
    data = request.json
    cur = conn.cursor()
    cur.execute("""INSERT INTO speed_questions (question_type, language, question_text, code_snippet, options, correct_answer, difficulty) VALUES (%s, %s, %s, %s, %s, %s, %s) RETURNING id""",
        (data["question_type"], data.get("language", "python"), data["question_text"], data.get("code_snippet", ""), data.get("options", []), data["correct_answer"], data.get("difficulty", "easy")))
    qid = cur.fetchone()[0]
    conn.commit(); cur.close(); conn.close()
    return jsonify({"id": qid}), 201


# ===== Routes: Typing Texts =====
@app.route("/api/typing/texts", methods=["GET"])
def get_typing_texts():
    language = request.args.get("language")
    difficulty = request.args.get("difficulty")
    conn = get_conn()
    cur = conn.cursor()
    query = "SELECT id, title, language, code_text, difficulty FROM typing_texts"
    conditions, params = [], []
    if language:
        conditions.append("language = %s"); params.append(language)
    if difficulty:
        conditions.append("difficulty = %s"); params.append(difficulty)
    if conditions:
        query += " WHERE " + " AND ".join(conditions)
    query += " ORDER BY id"
    cur.execute(query, params)
    rows = cur.fetchall()
    texts = [{"id": r[0], "title": r[1], "language": r[2], "code_text": r[3], "difficulty": r[4]} for r in rows]
    cur.close(); conn.close()
    return jsonify(texts)


@app.route("/api/typing/texts", methods=["POST"])
def create_typing_text():
    conn, user = require_admin()
    if not conn:
        return jsonify({"error": "Только для администратора"}), 403
    data = request.json
    cur = conn.cursor()
    cur.execute("INSERT INTO typing_texts (title, language, code_text, difficulty) VALUES (%s, %s, %s, %s) RETURNING id",
        (data["title"], data["language"], data["code_text"], data.get("difficulty", "easy")))
    tid = cur.fetchone()[0]
    conn.commit(); cur.close(); conn.close()
    return jsonify({"id": tid}), 201


@app.route("/api/typing/texts/<int:tid>", methods=["PUT"])
def update_typing_text(tid):
    conn, user = require_admin()
    if not conn:
        return jsonify({"error": "Только для администратора"}), 403
    data = request.json
    cur = conn.cursor()
    cur.execute("UPDATE typing_texts SET title=%s, language=%s, code_text=%s, difficulty=%s WHERE id=%s",
        (data["title"], data["language"], data["code_text"], data.get("difficulty", "easy"), tid))
    conn.commit(); cur.close(); conn.close()
    return jsonify({"ok": True})


@app.route("/api/typing/texts/<int:tid>", methods=["DELETE"])
def delete_typing_text(tid):
    conn, user = require_admin()
    if not conn:
        return jsonify({"error": "Только для администратора"}), 403
    cur = conn.cursor()
    cur.execute("DELETE FROM typing_texts WHERE id = %s", (tid,))
    conn.commit(); cur.close(); conn.close()
    return jsonify({"ok": True})


@app.route("/api/speed/questions/<int:qid>", methods=["PUT"])
def update_speed_question(qid):
    conn, user = require_admin()
    if not conn:
        return jsonify({"error": "Только для администратора"}), 403
    data = request.json
    cur = conn.cursor()
    cur.execute("""UPDATE speed_questions SET question_type=%s, language=%s, question_text=%s, code_snippet=%s, options=%s, correct_answer=%s, difficulty=%s WHERE id=%s""",
        (data["question_type"], data.get("language", "python"), data["question_text"], data.get("code_snippet", ""), data.get("options", []), data["correct_answer"], data.get("difficulty", "easy"), qid))
    conn.commit(); cur.close(); conn.close()
    return jsonify({"ok": True})


@app.route("/api/speed/questions/<int:qid>", methods=["DELETE"])
def delete_speed_question(qid):
    conn, user = require_admin()
    if not conn:
        return jsonify({"error": "Только для администратора"}), 403
    cur = conn.cursor()
    cur.execute("DELETE FROM speed_questions WHERE id = %s", (qid,))
    conn.commit(); cur.close(); conn.close()
    return jsonify({"ok": True})


@app.route("/api/admin/speed/questions", methods=["GET"])
def list_all_speed_questions():
    conn, user = require_admin()
    if not conn:
        return jsonify({"error": "Только для администратора"}), 403
    cur = conn.cursor()
    cur.execute("SELECT id, question_type, language, question_text, code_snippet, options, correct_answer, difficulty FROM speed_questions ORDER BY id")
    rows = cur.fetchall()
    questions = [{"id": r[0], "question_type": r[1], "language": r[2], "question_text": r[3], "code_snippet": r[4], "options": r[5], "correct_answer": r[6], "difficulty": r[7]} for r in rows]
    cur.close(); conn.close()
    return jsonify(questions)


# ===== Routes: Teacher Private Content =====

@app.route("/api/teacher/speed-questions", methods=["GET"])
def list_teacher_speed_questions():
    conn = get_conn()
    user = get_current_user(conn)
    if not user:
        conn.close()
        return jsonify({"error": "Требуется авторизация"}), 401
    cur = conn.cursor()
    cur.execute("SELECT id, question_type, language, question_text, code_snippet, options, correct_answer, difficulty FROM teacher_speed_questions WHERE owner_id=%s ORDER BY created_at DESC", (user["id"],))
    rows = cur.fetchall()
    questions = [{"id": r[0], "question_type": r[1], "language": r[2], "question_text": r[3], "code_snippet": r[4] or "", "options": r[5] or [], "correct_answer": r[6] or "", "difficulty": r[7]} for r in rows]
    cur.close(); conn.close()
    return jsonify(questions)


@app.route("/api/teacher/speed-questions", methods=["POST"])
def create_teacher_speed_question():
    conn = get_conn()
    user = get_current_user(conn)
    if not user:
        conn.close()
        return jsonify({"error": "Требуется авторизация"}), 401
    data = request.json or {}
    if not data.get("question_text"):
        conn.close()
        return jsonify({"error": "Текст вопроса обязателен"}), 400
    cur = conn.cursor()
    cur.execute(
        "INSERT INTO teacher_speed_questions (owner_id, question_type, language, question_text, code_snippet, options, correct_answer, difficulty) VALUES (%s,%s,%s,%s,%s,%s,%s,%s) RETURNING id",
        (user["id"], data.get("question_type", "output"), data.get("language", "python"),
         data["question_text"], data.get("code_snippet", ""), json.dumps(data.get("options", [])),
         data.get("correct_answer", ""), data.get("difficulty", "easy"))
    )
    qid = cur.fetchone()[0]
    conn.commit(); cur.close(); conn.close()
    return jsonify({"id": qid}), 201


@app.route("/api/teacher/speed-questions/public", methods=["POST"])
def create_public_speed_question_for_homework():
    """Allow any authenticated teacher to create a public speed question (for homework use)."""
    conn = get_conn()
    user = get_current_user(conn)
    if not user:
        conn.close()
        return jsonify({"error": "Требуется авторизация"}), 401
    data = request.json or {}
    if not data.get("question_text"):
        conn.close()
        return jsonify({"error": "Текст вопроса обязателен"}), 400
    cur = conn.cursor()
    cur.execute(
        "INSERT INTO speed_questions (question_type, language, question_text, code_snippet, options, correct_answer, difficulty) VALUES (%s,%s,%s,%s,%s,%s,%s) RETURNING id",
        (data.get("question_type", "output"), data.get("language", "python"),
         data["question_text"], data.get("code_snippet", ""),
         json.dumps(data.get("options", [])), data.get("correct_answer", ""), data.get("difficulty", "easy"))
    )
    qid = cur.fetchone()[0]
    conn.commit(); cur.close(); conn.close()
    return jsonify({"id": qid, "question_text": data["question_text"], "language": data.get("language", "python"),
                    "difficulty": data.get("difficulty", "easy"), "question_type": data.get("question_type", "output"),
                    "options": data.get("options", []), "correct_answer": data.get("correct_answer", ""),
                    "code_snippet": data.get("code_snippet", "")}), 201


@app.route("/api/teacher/speed-questions/<int:qid>", methods=["DELETE"])
def delete_teacher_speed_question(qid):
    conn = get_conn()
    user = get_current_user(conn)
    if not user:
        conn.close()
        return jsonify({"error": "Требуется авторизация"}), 401
    cur = conn.cursor()
    cur.execute("DELETE FROM teacher_speed_questions WHERE id=%s AND owner_id=%s", (qid, user["id"]))
    conn.commit(); cur.close(); conn.close()
    return jsonify({"ok": True})


@app.route("/api/teacher/typing-texts", methods=["GET"])
def list_teacher_typing_texts():
    conn = get_conn()
    user = get_current_user(conn)
    if not user:
        conn.close()
        return jsonify({"error": "Требуется авторизация"}), 401
    cur = conn.cursor()
    cur.execute("SELECT id, title, language, code_text, difficulty FROM teacher_typing_texts WHERE owner_id=%s ORDER BY created_at DESC", (user["id"],))
    rows = cur.fetchall()
    texts = [{"id": r[0], "title": r[1], "language": r[2], "code_text": r[3], "difficulty": r[4]} for r in rows]
    cur.close(); conn.close()
    return jsonify(texts)


@app.route("/api/teacher/typing-texts", methods=["POST"])
def create_teacher_typing_text():
    conn = get_conn()
    user = get_current_user(conn)
    if not user:
        conn.close()
        return jsonify({"error": "Требуется авторизация"}), 401
    data = request.json or {}
    if not data.get("title") or not data.get("code_text"):
        conn.close()
        return jsonify({"error": "Название и текст обязательны"}), 400
    cur = conn.cursor()
    cur.execute(
        "INSERT INTO teacher_typing_texts (owner_id, title, language, code_text, difficulty) VALUES (%s,%s,%s,%s,%s) RETURNING id",
        (user["id"], data["title"], data.get("language", "python"), data["code_text"], data.get("difficulty", "easy"))
    )
    tid = cur.fetchone()[0]
    conn.commit(); cur.close(); conn.close()
    return jsonify({"id": tid}), 201


@app.route("/api/teacher/typing-texts/<int:tid>", methods=["DELETE"])
def delete_teacher_typing_text(tid):
    conn = get_conn()
    user = get_current_user(conn)
    if not user:
        conn.close()
        return jsonify({"error": "Требуется авторизация"}), 401
    cur = conn.cursor()
    cur.execute("DELETE FROM teacher_typing_texts WHERE id=%s AND owner_id=%s", (tid, user["id"]))
    conn.commit(); cur.close(); conn.close()
    return jsonify({"ok": True})


# ===== Routes: Teacher Private Problems =====

@app.route("/api/teacher/problems", methods=["GET"])
def list_teacher_problems():
    conn = get_conn()
    user = get_current_user(conn)
    if not user:
        conn.close()
        return jsonify({"error": "Требуется авторизация"}), 401
    cur = conn.cursor()
    cur.execute("""
        SELECT id, title, description, difficulty, languages, starter_code_python,
               starter_code_cpp, starter_code_sql, test_cases, topic, created_at
        FROM teacher_problems WHERE owner_id=%s ORDER BY created_at DESC
    """, (user["id"],))
    rows = cur.fetchall()
    cur.close(); conn.close()
    return jsonify([{
        "id": r[0], "title": r[1], "description": r[2], "difficulty": r[3],
        "languages": r[4] or ["python"], "starter_code_python": r[5] or "",
        "starter_code_cpp": r[6] or "", "starter_code_sql": r[7] or "",
        "test_cases": r[8] or [], "topic": r[9] or "", "created_at": str(r[10])
    } for r in rows])


@app.route("/api/teacher/problems", methods=["POST"])
def create_teacher_problem():
    conn = get_conn()
    user = get_current_user(conn)
    if not user:
        conn.close()
        return jsonify({"error": "Требуется авторизация"}), 401
    cur = conn.cursor()
    cur.execute("SELECT subscription_plan FROM users WHERE id=%s", (user["id"],))
    plan = (cur.fetchone() or ["free"])[0]
    if plan not in ("education", "education_year", "corporate", "corporate_year") and not user.get("is_admin"):
        cur.close(); conn.close()
        return jsonify({"error": "Требуется подписка Education"}), 403
    data = request.json or {}
    title = (data.get("title") or "").strip()
    if not title:
        cur.close(); conn.close()
        return jsonify({"error": "Укажите название"}), 400
    cur.execute("""
        INSERT INTO teacher_problems (owner_id, title, description, difficulty, languages,
            starter_code_python, starter_code_cpp, starter_code_sql, test_cases, topic)
        VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s,%s) RETURNING id
    """, (user["id"], title, data.get("description",""), data.get("difficulty","easy"),
          data.get("languages",["python"]), data.get("starter_code_python",""),
          data.get("starter_code_cpp",""), data.get("starter_code_sql",""),
          json.dumps(data.get("test_cases",[])), data.get("topic","")))
    pid = cur.fetchone()[0]
    conn.commit(); cur.close(); conn.close()
    return jsonify({"id": pid}), 201


@app.route("/api/teacher/problems/<int:pid>", methods=["PUT"])
def update_teacher_problem(pid):
    conn = get_conn()
    user = get_current_user(conn)
    if not user:
        conn.close()
        return jsonify({"error": "Требуется авторизация"}), 401
    cur = conn.cursor()
    cur.execute("SELECT owner_id FROM teacher_problems WHERE id=%s", (pid,))
    row = cur.fetchone()
    if not row or row[0] != user["id"]:
        cur.close(); conn.close()
        return jsonify({"error": "Нет доступа"}), 403
    data = request.json or {}
    cur.execute("""
        UPDATE teacher_problems SET title=%s, description=%s, difficulty=%s, languages=%s,
            starter_code_python=%s, starter_code_cpp=%s, starter_code_sql=%s, test_cases=%s, topic=%s
        WHERE id=%s
    """, (data.get("title",""), data.get("description",""), data.get("difficulty","easy"),
          data.get("languages",["python"]), data.get("starter_code_python",""),
          data.get("starter_code_cpp",""), data.get("starter_code_sql",""),
          json.dumps(data.get("test_cases",[])), data.get("topic",""), pid))
    conn.commit(); cur.close(); conn.close()
    return jsonify({"ok": True})


@app.route("/api/teacher/problems/<int:pid>", methods=["DELETE"])
def delete_teacher_problem(pid):
    conn = get_conn()
    user = get_current_user(conn)
    if not user:
        conn.close()
        return jsonify({"error": "Требуется авторизация"}), 401
    cur = conn.cursor()
    cur.execute("DELETE FROM teacher_problems WHERE id=%s AND owner_id=%s", (pid, user["id"]))
    conn.commit(); cur.close(); conn.close()
    return jsonify({"ok": True})


# ===== Routes: Teacher Sets =====

@app.route("/api/teacher/sets", methods=["GET"])
def list_teacher_sets():
    conn = get_conn()
    user = get_current_user(conn)
    if not user:
        conn.close()
        return jsonify({"error": "Требуется авторизация"}), 401
    cur = conn.cursor()
    cur.execute("SELECT id, name, description, created_at FROM teacher_sets WHERE owner_id=%s ORDER BY created_at DESC", (user["id"],))
    rows = cur.fetchall()
    result = []
    for r in rows:
        cur.execute("SELECT id, item_type, item_id, position FROM teacher_set_items WHERE set_id=%s ORDER BY position", (r[0],))
        items = [{"id": i[0], "item_type": i[1], "item_id": i[2], "position": i[3]} for i in cur.fetchall()]
        result.append({"id": r[0], "name": r[1], "description": r[2], "created_at": str(r[3]), "items": items})
    cur.close(); conn.close()
    return jsonify(result)


@app.route("/api/teacher/sets", methods=["POST"])
def create_teacher_set():
    conn = get_conn()
    user = get_current_user(conn)
    if not user:
        conn.close()
        return jsonify({"error": "Требуется авторизация"}), 401
    cur = conn.cursor()
    cur.execute("SELECT subscription_plan FROM users WHERE id=%s", (user["id"],))
    plan = (cur.fetchone() or ["free"])[0]
    if plan not in ("education", "education_year", "corporate", "corporate_year") and not user.get("is_admin"):
        cur.close(); conn.close()
        return jsonify({"error": "Требуется подписка Education"}), 403
    data = request.json or {}
    name = (data.get("name") or "").strip()
    if not name:
        cur.close(); conn.close()
        return jsonify({"error": "Укажите название набора"}), 400
    cur.execute("INSERT INTO teacher_sets (owner_id, name, description) VALUES (%s,%s,%s) RETURNING id",
                (user["id"], name, data.get("description","")))
    sid = cur.fetchone()[0]
    items = data.get("items", [])
    for i, item in enumerate(items):
        cur.execute("INSERT INTO teacher_set_items (set_id, item_type, item_id, position) VALUES (%s,%s,%s,%s)",
                    (sid, item.get("item_type"), item.get("item_id"), i))
    conn.commit(); cur.close(); conn.close()
    return jsonify({"id": sid}), 201


@app.route("/api/teacher/sets/<int:sid>", methods=["PUT"])
def update_teacher_set(sid):
    conn = get_conn()
    user = get_current_user(conn)
    if not user:
        conn.close()
        return jsonify({"error": "Требуется авторизация"}), 401
    cur = conn.cursor()
    cur.execute("SELECT owner_id FROM teacher_sets WHERE id=%s", (sid,))
    row = cur.fetchone()
    if not row or row[0] != user["id"]:
        cur.close(); conn.close()
        return jsonify({"error": "Нет доступа"}), 403
    data = request.json or {}
    cur.execute("UPDATE teacher_sets SET name=%s, description=%s WHERE id=%s",
                (data.get("name",""), data.get("description",""), sid))
    cur.execute("DELETE FROM teacher_set_items WHERE set_id=%s", (sid,))
    for i, item in enumerate(data.get("items", [])):
        cur.execute("INSERT INTO teacher_set_items (set_id, item_type, item_id, position) VALUES (%s,%s,%s,%s)",
                    (sid, item.get("item_type"), item.get("item_id"), i))
    conn.commit(); cur.close(); conn.close()
    return jsonify({"ok": True})


@app.route("/api/teacher/sets/<int:sid>", methods=["DELETE"])
def delete_teacher_set(sid):
    conn = get_conn()
    user = get_current_user(conn)
    if not user:
        conn.close()
        return jsonify({"error": "Требуется авторизация"}), 401
    cur = conn.cursor()
    cur.execute("DELETE FROM teacher_sets WHERE id=%s AND owner_id=%s", (sid, user["id"]))
    conn.commit(); cur.close(); conn.close()
    return jsonify({"ok": True})


# ===== Routes: Tutoring (Individual Students) =====

@app.route("/api/tutor/invite", methods=["POST"])
def create_tutor_invite():
    """Teacher creates a tutoring invite code for individual students."""
    conn = get_conn()
    user = get_current_user(conn)
    if not user:
        conn.close()
        return jsonify({"error": "Требуется авторизация"}), 401
    cur = conn.cursor()
    cur.execute("SELECT subscription_plan FROM users WHERE id=%s", (user["id"],))
    plan = (cur.fetchone() or ["free"])[0]
    if plan not in ("education", "education_year", "corporate", "corporate_year") and not user.get("is_admin"):
        cur.close(); conn.close()
        return jsonify({"error": "Требуется подписка Education"}), 403
    import datetime as _dt
    invite_code = secrets.token_hex(4).upper()
    expires_at = _dt.datetime.utcnow() + _dt.timedelta(days=7)
    cur.execute("INSERT INTO tutor_invites (teacher_id, invite_code, expires_at) VALUES (%s,%s,%s) RETURNING id, invite_code",
                (user["id"], invite_code, expires_at))
    row = cur.fetchone()
    conn.commit(); cur.close(); conn.close()
    return jsonify({"invite_code": row[1]}), 201


@app.route("/api/tutor/join", methods=["POST"])
def join_tutor():
    """Student joins a teacher's tutoring via invite code."""
    conn = get_conn()
    user = get_current_user(conn)
    if not user:
        conn.close()
        return jsonify({"error": "Требуется авторизация"}), 401
    data = request.json or {}
    code = (data.get("invite_code") or "").strip().upper()
    cur = conn.cursor()
    cur.execute("SELECT teacher_id FROM tutor_invites WHERE invite_code=%s AND expires_at > NOW()", (code,))
    row = cur.fetchone()
    if not row:
        cur.close(); conn.close()
        return jsonify({"error": "Неверный или просроченный код"}), 404
    teacher_id = row[0]
    try:
        cur.execute("INSERT INTO tutor_students (teacher_id, student_id) VALUES (%s,%s)", (teacher_id, user["id"]))
        conn.commit()
    except Exception:
        conn.rollback()
    cur.close(); conn.close()
    return jsonify({"ok": True, "teacher_id": teacher_id})


@app.route("/api/tutor/students", methods=["GET"])
def list_tutor_students():
    """Teacher lists their individual students."""
    conn = get_conn()
    user = get_current_user(conn)
    if not user:
        conn.close()
        return jsonify({"error": "Требуется авторизация"}), 401
    cur = conn.cursor()
    cur.execute("""
        SELECT u.id, u.username, ts.added_at
        FROM tutor_students ts JOIN users u ON u.id=ts.student_id
        WHERE ts.teacher_id=%s ORDER BY ts.added_at DESC
    """, (user["id"],))
    rows = cur.fetchall()
    cur.close(); conn.close()
    return jsonify([{"id": r[0], "username": r[1], "added_at": str(r[2])} for r in rows])


@app.route("/api/tutor/students/<int:uid>", methods=["DELETE"])
def remove_tutor_student(uid):
    """Teacher removes an individual student."""
    conn = get_conn()
    user = get_current_user(conn)
    if not user:
        conn.close()
        return jsonify({"error": "Требуется авторизация"}), 401
    cur = conn.cursor()
    cur.execute("DELETE FROM tutor_students WHERE teacher_id=%s AND student_id=%s", (user["id"], uid))
    conn.commit(); cur.close(); conn.close()
    return jsonify({"ok": True})


@app.route("/api/tutor/teachers", methods=["GET"])
def list_my_tutors():
    """Student lists their tutors."""
    conn = get_conn()
    user = get_current_user(conn)
    if not user:
        conn.close()
        return jsonify({"error": "Требуется авторизация"}), 401
    cur = conn.cursor()
    cur.execute("""
        SELECT u.id, u.username, ts.added_at
        FROM tutor_students ts JOIN users u ON u.id=ts.teacher_id
        WHERE ts.student_id=%s ORDER BY ts.added_at DESC
    """, (user["id"],))
    rows = cur.fetchall()
    cur.close(); conn.close()
    return jsonify([{"id": r[0], "username": r[1], "added_at": str(r[2])} for r in rows])


# ===== Routes: Teacher Exams (New System with Variants) =====

@app.route("/api/teacher/exams", methods=["GET"])
def list_teacher_exams():
    conn = get_conn()
    user = get_current_user(conn)
    if not user:
        conn.close()
        return jsonify({"error": "Требуется авторизация"}), 401
    cur = conn.cursor()
    cur.execute("""
        SELECT id, title, description, join_code, time_limit_minutes, status,
               target_class_id, target_student_id, created_at, opened_at, closed_at
        FROM teacher_exams WHERE owner_id=%s ORDER BY created_at DESC
    """, (user["id"],))
    rows = cur.fetchall()
    result = []
    for r in rows:
        exam = {
            "id": r[0], "title": r[1], "description": r[2], "join_code": r[3],
            "time_limit_minutes": r[4], "status": r[5], "target_class_id": r[6],
            "target_student_id": r[7], "created_at": str(r[8]),
            "opened_at": str(r[9]) if r[9] else None, "closed_at": str(r[10]) if r[10] else None
        }
        # Get task count
        cur.execute("SELECT COUNT(*) FROM teacher_exam_tasks WHERE exam_id=%s", (r[0],))
        exam["task_count"] = cur.fetchone()[0]
        # Get sessions
        cur.execute("""
            SELECT tes.id, u.username, tes.status, tes.started_at, tes.completed_at
            FROM teacher_exam_sessions tes JOIN users u ON u.id=tes.student_id
            WHERE tes.exam_id=%s ORDER BY tes.started_at DESC
        """, (r[0],))
        exam["sessions"] = [{"id": s[0], "student_name": s[1], "status": s[2],
                              "started_at": str(s[3]) if s[3] else None,
                              "completed_at": str(s[4]) if s[4] else None} for s in cur.fetchall()]
        result.append(exam)
    cur.close(); conn.close()
    return jsonify(result)


@app.route("/api/teacher/exams", methods=["POST"])
def create_teacher_exam():
    conn = get_conn()
    user = get_current_user(conn)
    if not user:
        conn.close()
        return jsonify({"error": "Требуется авторизация"}), 401
    cur = conn.cursor()
    cur.execute("SELECT subscription_plan FROM users WHERE id=%s", (user["id"],))
    plan = (cur.fetchone() or ["free"])[0]
    if plan not in ("education", "education_year", "corporate", "corporate_year") and not user.get("is_admin"):
        cur.close(); conn.close()
        return jsonify({"error": "Требуется подписка Education"}), 403
    data = request.json or {}
    title = (data.get("title") or "").strip()
    if not title:
        cur.close(); conn.close()
        return jsonify({"error": "Укажите название экзамена"}), 400
    join_code = secrets.token_hex(4).upper()
    cur.execute("""
        INSERT INTO teacher_exams (owner_id, title, description, join_code, time_limit_minutes,
            target_class_id, target_student_id)
        VALUES (%s,%s,%s,%s,%s,%s,%s) RETURNING id
    """, (user["id"], title, data.get("description",""), join_code,
          data.get("time_limit_minutes", 60), data.get("target_class_id"), data.get("target_student_id")))
    eid = cur.fetchone()[0]
    # Create tasks with variants
    for pos, task in enumerate(data.get("tasks", [])):
        cur.execute("INSERT INTO teacher_exam_tasks (exam_id, position, task_type) VALUES (%s,%s,%s) RETURNING id",
                    (eid, pos, task.get("task_type","problem")))
        tid = cur.fetchone()[0]
        for variant in task.get("variants", []):
            cur.execute("""
                INSERT INTO teacher_exam_variants (task_id, item_type, item_id, is_teacher_problem)
                VALUES (%s,%s,%s,%s)
            """, (tid, variant.get("item_type","problem"), variant.get("item_id"),
                  variant.get("is_teacher_problem", False)))
    conn.commit(); cur.close(); conn.close()
    return jsonify({"id": eid, "join_code": join_code}), 201


@app.route("/api/teacher/exams/<int:eid>", methods=["GET"])
def get_teacher_exam(eid):
    conn = get_conn()
    user = get_current_user(conn)
    if not user:
        conn.close()
        return jsonify({"error": "Требуется авторизация"}), 401
    cur = conn.cursor()
    cur.execute("""
        SELECT id, title, description, join_code, time_limit_minutes, status,
               target_class_id, target_student_id, created_at, opened_at, closed_at, owner_id
        FROM teacher_exams WHERE id=%s
    """, (eid,))
    row = cur.fetchone()
    if not row:
        cur.close(); conn.close()
        return jsonify({"error": "Не найден"}), 404
    if row[11] != user["id"] and not user.get("is_admin"):
        cur.close(); conn.close()
        return jsonify({"error": "Нет доступа"}), 403
    exam = {
        "id": row[0], "title": row[1], "description": row[2], "join_code": row[3],
        "time_limit_minutes": row[4], "status": row[5], "target_class_id": row[6],
        "target_student_id": row[7], "created_at": str(row[8]),
        "opened_at": str(row[9]) if row[9] else None, "closed_at": str(row[10]) if row[10] else None
    }
    # Get tasks with variants
    cur.execute("SELECT id, position, task_type FROM teacher_exam_tasks WHERE exam_id=%s ORDER BY position", (eid,))
    tasks = []
    for t in cur.fetchall():
        cur.execute("SELECT id, item_type, item_id, is_teacher_problem FROM teacher_exam_variants WHERE task_id=%s", (t[0],))
        variants = [{"id": v[0], "item_type": v[1], "item_id": v[2], "is_teacher_problem": v[3]} for v in cur.fetchall()]
        tasks.append({"id": t[0], "position": t[1], "task_type": t[2], "variants": variants})
    exam["tasks"] = tasks
    cur.close(); conn.close()
    return jsonify(exam)


@app.route("/api/teacher/exams/<int:eid>", methods=["PUT"])
def update_teacher_exam(eid):
    conn = get_conn()
    user = get_current_user(conn)
    if not user:
        conn.close()
        return jsonify({"error": "Требуется авторизация"}), 401
    cur = conn.cursor()
    cur.execute("SELECT owner_id, status FROM teacher_exams WHERE id=%s", (eid,))
    row = cur.fetchone()
    if not row or row[0] != user["id"]:
        cur.close(); conn.close()
        return jsonify({"error": "Нет доступа"}), 403
    data = request.json or {}
    cur.execute("""
        UPDATE teacher_exams SET title=%s, description=%s, time_limit_minutes=%s,
            target_class_id=%s, target_student_id=%s
        WHERE id=%s
    """, (data.get("title",""), data.get("description",""), data.get("time_limit_minutes",60),
          data.get("target_class_id"), data.get("target_student_id"), eid))
    if "tasks" in data:
        # Delete old tasks and variants, recreate
        cur.execute("DELETE FROM teacher_exam_tasks WHERE exam_id=%s", (eid,))
        for pos, task in enumerate(data["tasks"]):
            cur.execute("INSERT INTO teacher_exam_tasks (exam_id, position, task_type) VALUES (%s,%s,%s) RETURNING id",
                        (eid, pos, task.get("task_type","problem")))
            tid = cur.fetchone()[0]
            for variant in task.get("variants", []):
                cur.execute("INSERT INTO teacher_exam_variants (task_id, item_type, item_id, is_teacher_problem) VALUES (%s,%s,%s,%s)",
                            (tid, variant.get("item_type","problem"), variant.get("item_id"), variant.get("is_teacher_problem", False)))
    conn.commit(); cur.close(); conn.close()
    return jsonify({"ok": True})


@app.route("/api/teacher/exams/<int:eid>/open", methods=["POST"])
def open_teacher_exam(eid):
    """Teacher opens the exam (makes it joinable by code)."""
    conn = get_conn()
    user = get_current_user(conn)
    if not user:
        conn.close()
        return jsonify({"error": "Требуется авторизация"}), 401
    cur = conn.cursor()
    cur.execute("SELECT owner_id FROM teacher_exams WHERE id=%s", (eid,))
    row = cur.fetchone()
    if not row or row[0] != user["id"]:
        cur.close(); conn.close()
        return jsonify({"error": "Нет доступа"}), 403
    cur.execute("UPDATE teacher_exams SET status='open', opened_at=NOW() WHERE id=%s", (eid,))
    conn.commit(); cur.close(); conn.close()
    return jsonify({"ok": True})


@app.route("/api/teacher/exams/<int:eid>/close", methods=["POST"])
def close_teacher_exam(eid):
    conn = get_conn()
    user = get_current_user(conn)
    if not user:
        conn.close()
        return jsonify({"error": "Требуется авторизация"}), 401
    cur = conn.cursor()
    cur.execute("SELECT owner_id FROM teacher_exams WHERE id=%s", (eid,))
    row = cur.fetchone()
    if not row or row[0] != user["id"]:
        cur.close(); conn.close()
        return jsonify({"error": "Нет доступа"}), 403
    cur.execute("UPDATE teacher_exams SET status='closed', closed_at=NOW() WHERE id=%s", (eid,))
    conn.commit(); cur.close(); conn.close()
    return jsonify({"ok": True})


@app.route("/api/teacher/exams/<int:eid>", methods=["DELETE"])
def delete_teacher_exam(eid):
    conn = get_conn()
    user = get_current_user(conn)
    if not user:
        conn.close()
        return jsonify({"error": "Требуется авторизация"}), 401
    cur = conn.cursor()
    cur.execute("DELETE FROM teacher_exams WHERE id=%s AND owner_id=%s", (eid, user["id"]))
    conn.commit(); cur.close(); conn.close()
    return jsonify({"ok": True})


@app.route("/api/teacher/exams/<int:eid>/sessions", methods=["GET"])
def get_exam_sessions(eid):
    """Teacher views all student sessions for an exam."""
    conn = get_conn()
    user = get_current_user(conn)
    if not user:
        conn.close()
        return jsonify({"error": "Требуется авторизация"}), 401
    cur = conn.cursor()
    cur.execute("SELECT owner_id FROM teacher_exams WHERE id=%s", (eid,))
    row = cur.fetchone()
    if not row or row[0] != user["id"]:
        cur.close(); conn.close()
        return jsonify({"error": "Нет доступа"}), 403
    cur.execute("""
        SELECT tes.id, u.id, u.username, tes.status, tes.started_at, tes.completed_at,
               tes.assigned_variants, tes.results
        FROM teacher_exam_sessions tes JOIN users u ON u.id=tes.student_id
        WHERE tes.exam_id=%s ORDER BY tes.started_at DESC
    """, (eid,))
    rows = cur.fetchall()
    cur.close(); conn.close()
    return jsonify([{
        "id": r[0], "student_id": r[1], "student_name": r[2], "status": r[3],
        "started_at": str(r[4]) if r[4] else None,
        "completed_at": str(r[5]) if r[5] else None,
        "assigned_variants": r[6] or {}, "results": r[7] or {}
    } for r in rows])


# ===== Routes: Student Exam (Join by Code) =====

import random as _random

@app.route("/api/exam-student/join", methods=["POST"])
def student_join_exam():
    """Student joins an exam by code. Assigns random variants for each task."""
    conn = get_conn()
    user = get_current_user(conn)
    if not user:
        conn.close()
        return jsonify({"error": "Требуется авторизация"}), 401
    data = request.json or {}
    code = (data.get("join_code") or "").strip().upper()
    cur = conn.cursor()
    cur.execute("""
        SELECT id, title, time_limit_minutes, status, target_class_id, target_student_id
        FROM teacher_exams WHERE join_code=%s
    """, (code,))
    exam = cur.fetchone()
    if not exam:
        cur.close(); conn.close()
        return jsonify({"error": "Экзамен не найден"}), 404
    if exam[3] != 'open':
        cur.close(); conn.close()
        return jsonify({"error": "Экзамен не открыт"}), 403
    # Access check: if target_class_id, student must be in class; if target_student_id, must match
    if exam[5] and exam[5] != user["id"]:
        cur.close(); conn.close()
        return jsonify({"error": "Этот экзамен для другого ученика"}), 403
    if exam[4]:
        cur.execute("SELECT 1 FROM class_members WHERE class_id=%s AND student_id=%s", (exam[4], user["id"]))
        if not cur.fetchone():
            cur.close(); conn.close()
            return jsonify({"error": "Вы не состоите в классе для этого экзамена"}), 403
    # Check for existing session
    cur.execute("SELECT id, status FROM teacher_exam_sessions WHERE exam_id=%s AND student_id=%s", (exam[0], user["id"]))
    existing = cur.fetchone()
    if existing:
        cur.close(); conn.close()
        return jsonify({"session_id": existing[0], "status": existing[1], "exam_id": exam[0]})
    # Assign random variants for each task
    cur.execute("SELECT id, task_type FROM teacher_exam_tasks WHERE exam_id=%s ORDER BY position", (exam[0],))
    tasks = cur.fetchall()
    assigned_variants = {}
    assigned_items = []
    for task in tasks:
        cur.execute("SELECT id, item_type, item_id, is_teacher_problem FROM teacher_exam_variants WHERE task_id=%s", (task[0],))
        variants = cur.fetchall()
        if variants:
            chosen = _random.choice(variants)
            assigned_variants[str(task[0])] = {
                "variant_id": chosen[0], "item_type": chosen[1],
                "item_id": chosen[2], "is_teacher_problem": chosen[3]
            }
            assigned_items.append({"task_id": task[0], "task_type": task[1], **assigned_variants[str(task[0])]})
    cur.execute("""
        INSERT INTO teacher_exam_sessions (exam_id, student_id, assigned_variants)
        VALUES (%s,%s,%s) RETURNING id
    """, (exam[0], user["id"], json.dumps(assigned_variants)))
    session_id = cur.fetchone()[0]
    conn.commit(); cur.close(); conn.close()
    return jsonify({"session_id": session_id, "exam_id": exam[0], "assigned_items": assigned_items,
                    "time_limit_minutes": exam[2], "title": exam[1]})


@app.route("/api/exam-student/<int:sid>", methods=["GET"])
def get_student_exam_session(sid):
    conn = get_conn()
    user = get_current_user(conn)
    if not user:
        conn.close()
        return jsonify({"error": "Требуется авторизация"}), 401
    cur = conn.cursor()
    cur.execute("""
        SELECT tes.id, tes.exam_id, tes.assigned_variants, tes.status, tes.started_at, tes.results,
               te.title, te.time_limit_minutes, te.join_code
        FROM teacher_exam_sessions tes JOIN teacher_exams te ON te.id=tes.exam_id
        WHERE tes.id=%s AND tes.student_id=%s
    """, (sid, user["id"]))
    row = cur.fetchone()
    if not row:
        cur.close(); conn.close()
        return jsonify({"error": "Не найдено"}), 404
    import datetime as _dt
    elapsed = 0
    if row[4]:
        elapsed = int(((_dt.datetime.utcnow() - row[4].replace(tzinfo=None)).total_seconds()) / 60)
    remaining = max(0, row[7] - elapsed)
    assigned = row[2] or {}
    # Resolve assigned items
    items = []
    for task_id, v in assigned.items():
        item = {"task_id": int(task_id), **v}
        if v["is_teacher_problem"]:
            cur.execute("SELECT id, title, description, languages, starter_code_python, starter_code_cpp, starter_code_sql, test_cases FROM teacher_problems WHERE id=%s", (v["item_id"],))
        else:
            cur.execute("SELECT id, title, description, languages, starter_code_python, starter_code_cpp, starter_code_sql, '' FROM problems WHERE id=%s", (v["item_id"],))
        p = cur.fetchone()
        if p:
            item["problem"] = {"id": p[0], "title": p[1], "description": p[2], "languages": p[3],
                                "starter_code_python": p[4] or "", "starter_code_cpp": p[5] or "",
                                "starter_code_sql": p[6] or ""}
        items.append(item)
    cur.close(); conn.close()
    return jsonify({
        "id": row[0], "exam_id": row[1], "status": row[3],
        "exam_title": row[6], "time_limit_minutes": row[7],
        "remaining_minutes": remaining, "results": row[5] or {},
        "items": items
    })


@app.route("/api/exam-student/<int:sid>/complete", methods=["POST"])
def complete_student_exam_session(sid):
    conn = get_conn()
    user = get_current_user(conn)
    if not user:
        conn.close()
        return jsonify({"error": "Требуется авторизация"}), 401
    cur = conn.cursor()
    cur.execute("SELECT status FROM teacher_exam_sessions WHERE id=%s AND student_id=%s", (sid, user["id"]))
    row = cur.fetchone()
    if not row:
        cur.close(); conn.close()
        return jsonify({"error": "Не найдено"}), 404
    if row[0] == "completed":
        cur.close(); conn.close()
        return jsonify({"error": "Уже завершён"}), 400
    data = request.json or {}
    results = data.get("results", {})
    cur.execute("UPDATE teacher_exam_sessions SET status='completed', completed_at=NOW(), results=%s WHERE id=%s",
                (json.dumps(results), sid))
    conn.commit(); cur.close(); conn.close()
    return jsonify({"ok": True})


# ===== Routes: Unified Join (Lesson / Exam / Quiz by Code) =====

@app.route("/api/join", methods=["POST"])
def unified_join():
    """Look up what a code corresponds to (lesson, exam, quiz conduct, class, or tutor)."""
    data = request.json or {}
    code = (data.get("code") or "").strip().upper()
    if not code:
        return jsonify({"error": "Введите код"}), 400
    conn = get_conn()
    cur = conn.cursor()
    # Check lesson
    cur.execute("SELECT id, class_id, status FROM lesson_sessions WHERE join_code=%s AND status='active'", (code,))
    row = cur.fetchone()
    if row:
        cur.close(); conn.close()
        return jsonify({"type": "lesson", "join_code": code, "id": row[0]})
    # Check teacher exam
    cur.execute("SELECT id, title, status FROM teacher_exams WHERE join_code=%s", (code,))
    row = cur.fetchone()
    if row:
        cur.close(); conn.close()
        return jsonify({"type": "exam", "join_code": code, "id": row[0], "title": row[1], "status": row[2]})
    # Check quiz conduct
    cur.execute("SELECT id, status FROM quiz_conduct_sessions WHERE join_code=%s", (code,))
    row = cur.fetchone()
    if row:
        cur.close(); conn.close()
        return jsonify({"type": "quiz", "join_code": code, "id": row[0], "status": row[1]})
    # Check class join code
    cur.execute("SELECT id, name FROM classes WHERE join_code=%s", (code,))
    row = cur.fetchone()
    if row:
        cur.close(); conn.close()
        return jsonify({"type": "class", "join_code": code, "id": row[0], "title": row[1]})
    # Check tutor invite code
    cur.execute("SELECT teacher_id FROM tutor_invites WHERE invite_code=%s AND expires_at > NOW()", (code,))
    row = cur.fetchone()
    if row:
        cur.close(); conn.close()
        return jsonify({"type": "tutor", "join_code": code, "id": row[0]})
    cur.close(); conn.close()
    return jsonify({"error": "Код не найден"}), 404


# ===== Routes: User Management (Super Admin) =====
@app.route("/api/admin/users", methods=["GET"])
def list_users():
    conn, user = require_super_admin()
    if not conn:
        return jsonify({"error": "Только для главного администратора"}), 403
    cur = conn.cursor()
    cur.execute("""
        SELECT u.id, u.username, u.is_admin, u.is_super_admin, u.created_at, u.subscription_plan,
               s.expires_at
        FROM users u
        LEFT JOIN subscriptions s ON s.user_id = u.id
        ORDER BY u.id, s.created_at DESC NULLS LAST
    """)
    rows = cur.fetchall()
    seen = set()
    users = []
    for r in rows:
        if r[0] in seen:
            continue
        seen.add(r[0])
        users.append({
            "id": r[0], "username": r[1], "is_admin": r[2], "is_super_admin": r[3],
            "created_at": r[4].isoformat() if r[4] else None,
            "plan": r[5] or "free",
            "expires_at": r[6].isoformat() if r[6] else None,
        })
    cur.close(); conn.close()
    return jsonify(users)


@app.route("/api/admin/users", methods=["POST"])
def create_admin_user():
    conn, user = require_super_admin()
    if not conn:
        return jsonify({"error": "Только для главного администратора"}), 403
    data = request.json
    username = (data.get("username") or "").strip()
    password = data.get("password") or ""
    is_admin = data.get("is_admin", True)
    is_super = data.get("is_super_admin", False)
    if len(username) < 3 or len(password) < 4:
        conn.close()
        return jsonify({"error": "Логин минимум 3 символа, пароль минимум 4 символа"}), 400
    cur = conn.cursor()
    cur.execute("SELECT id FROM users WHERE username = %s", (username,))
    if cur.fetchone():
        cur.close(); conn.close()
        return jsonify({"error": "Такой логин уже занят"}), 400
    pw_hash = hash_password(password)
    token = secrets.token_hex(32)
    cur.execute(
        "INSERT INTO users (username, password_hash, is_admin, is_super_admin, token) VALUES (%s, %s, %s, %s, %s) RETURNING id",
        (username, pw_hash, is_admin, is_super, token)
    )
    uid = cur.fetchone()[0]
    conn.commit(); cur.close(); conn.close()
    return jsonify({"id": uid, "username": username}), 201


@app.route("/api/admin/users/<int:uid>", methods=["PUT"])
def update_user_role(uid):
    conn, user = require_super_admin()
    if not conn:
        return jsonify({"error": "Только для главного администратора"}), 403
    data = request.json
    cur = conn.cursor()
    cur.execute(
        "UPDATE users SET is_admin = %s, is_super_admin = %s WHERE id = %s",
        (data.get("is_admin", False), data.get("is_super_admin", False), uid)
    )
    conn.commit(); cur.close(); conn.close()
    return jsonify({"ok": True})


@app.route("/api/admin/users/<int:uid>", methods=["DELETE"])
def delete_user(uid):
    conn, user = require_super_admin()
    if not conn:
        return jsonify({"error": "Только для главного администратора"}), 403
    if user["id"] == uid:
        conn.close()
        return jsonify({"error": "Нельзя удалить самого себя"}), 400
    cur = conn.cursor()
    cur.execute("DELETE FROM users WHERE id = %s", (uid,))
    conn.commit(); cur.close(); conn.close()
    return jsonify({"ok": True})


@app.route("/api/admin/users/<int:uid>/subscription", methods=["POST"])
def admin_set_subscription(uid):
    """Super admin can assign any plan to any user, with optional expiry date."""
    conn, user = require_super_admin()
    if not conn:
        return jsonify({"error": "Только для главного администратора"}), 403
    data = request.json or {}
    new_plan = data.get("plan", "free")
    valid_plans = ("free", "quiz", "education", "education_year", "corporate", "corporate_year")
    if new_plan not in valid_plans:
        conn.close()
        return jsonify({"error": "Неверный план"}), 400

    # days=None means permanent (no expiry)
    days = data.get("days")
    if days is not None:
        try:
            days = int(days)
            if days <= 0:
                raise ValueError
        except (ValueError, TypeError):
            conn.close()
            return jsonify({"error": "Количество дней должно быть положительным числом"}), 400

    import datetime as _dt
    cur = conn.cursor()
    cur.execute("UPDATE users SET subscription_plan=%s WHERE id=%s", (new_plan, uid))
    cur.execute("DELETE FROM subscriptions WHERE user_id=%s", (uid,))
    if new_plan != "free":
        expires_at = (_dt.datetime.utcnow() + _dt.timedelta(days=days)) if days is not None else None
        cur.execute(
            "INSERT INTO subscriptions (user_id, plan, expires_at) VALUES (%s, %s, %s)",
            (uid, new_plan, expires_at)
        )
    conn.commit(); cur.close(); conn.close()
    return jsonify({"ok": True, "plan": new_plan})


# ===== AI Generation =====
OPENROUTER_MODELS_FREE = {
    "arcee-ai/trinity-large-preview:free": "Arcee Trinity",
}
OPENROUTER_MODELS_PAID = {
    "openai/gpt-5-nano": "GPT-5 Nano (рекомендуется)",
    "arcee-ai/trinity-large-preview:free": "Arcee Trinity",
}
# Keep combined for validation
OPENROUTER_MODELS = {**OPENROUTER_MODELS_FREE, **OPENROUTER_MODELS_PAID}

FREE_AI_MODEL = "arcee-ai/trinity-large-preview:free"
PAID_AI_MODEL = "openai/gpt-5-nano"

DEFAULT_OPENROUTER_KEY = os.environ.get("OPENROUTER_API_KEY", "")

EDU_PLANS = ("education", "education_year", "corporate", "corporate_year", "quiz")


def generate_with_openrouter(task_type, language, difficulty, question_type=None, model=None, custom_prompt=None, user_plan=None):
    api_key = DEFAULT_OPENROUTER_KEY
    if not api_key:
        raise ValueError("OPENROUTER_API_KEY environment variable is not set")
    # Free users can only use arcee-ai; paid users get paid model by default
    is_paid = user_plan and user_plan in EDU_PLANS
    if not is_paid:
        model = FREE_AI_MODEL
    elif model not in OPENROUTER_MODELS:
        model = PAID_AI_MODEL

    diff_ru = {"easy": "лёгкий", "medium": "средний", "hard": "сложный"}.get(difficulty, difficulty)
    lang_name = {"python": "Python", "cpp": "C++", "sql": "SQL (SQLite)", "javascript": "JavaScript (Node.js)", "java": "Java", "go": "Go", "c": "C", "rust": "Rust", "php": "PHP", "ruby": "Ruby"}.get(language, language)
    custom_note = f"\nДополнительные требования к заданию: {custom_prompt.strip()}" if custom_prompt and custom_prompt.strip() else ""

    if task_type == "speed":
        qtype = question_type or "output"
        qtype_ru = {"output": "угадай вывод кода", "error": "найди ошибку в коде", "completion": "допиши строку кода"}.get(qtype, qtype)
        prompt = (
            f"Сгенерируй вопрос для викторины по программированию.\n"
            f"Язык: {lang_name}\nСложность: {diff_ru}\nТип: {qtype_ru}\n"
            f"Верни ТОЛЬКО JSON без markdown и пояснений.\n"
            f"ВАЖНО: поле correct_answer должно содержать ПОЛНЫЙ ТЕКСТ правильного варианта, точно совпадающий с одним из элементов массива options.\n"
            f'{{"question_type":"{qtype}","language":"{language}","question_text":"Текст вопроса","code_snippet":"код или пустая строка","options":["Вариант A","Вариант B","Вариант C","Вариант D"],"correct_answer":"Вариант C","difficulty":"{difficulty}"}}'
            + custom_note
        )
    elif task_type == "typing":
        prompt = (
            f"Сгенерируй короткий фрагмент кода для тренажёра скоростного набора.\n"
            f"Язык: {lang_name}\nСложность: {diff_ru}\nДлина: 3-8 строк, реалистичный обучающий код.\n"
            f"Верни ТОЛЬКО JSON без markdown:\n"
            f'{{"title":"...","language":"{language}","code_text":"...","difficulty":"{difficulty}"}}'
            + custom_note
        )
    else:
        lang_list = f'["{language}"]'
        if language == "sql":
            lang_fields = '"starter_code_sql":"-- твой SQL запрос"'
        elif language in ("python", "cpp"):
            lang_fields = '"starter_code_python":"...","starter_code_cpp":"..."'
            lang_list = '["python","cpp"]'
        else:
            lang_fields = f'"starter_codes":{{"{language}":"// стартовый код на {lang_name}"}}'
        prompt = (
            f"Сгенерируй задачу по программированию.\nЯзык: {lang_name}\nСложность: {diff_ru}\n"
            f"Верни ТОЛЬКО JSON без markdown:\n"
            f'{{"title":"...","description":"Описание на русском в markdown...","difficulty":"{difficulty}",'
            f'"languages":{lang_list},{lang_fields},'
            f'"test_cases":[{{"input":"...","expected_output":"...","is_sample":true}},{{"input":"...","expected_output":"...","is_sample":false}}]}}'
            + custom_note
        )

    payload = json.dumps({
        "model": model,
        "messages": [{"role": "user", "content": prompt}],
    }).encode("utf-8")

    req = urllib.request.Request(
        "https://openrouter.ai/api/v1/chat/completions",
        data=payload,
        headers={"Authorization": f"Bearer {api_key}", "Content-Type": "application/json"},
    )
    try:
        with urllib.request.urlopen(req, timeout=30) as resp:
            result = json.loads(resp.read().decode("utf-8"))
            content = result["choices"][0]["message"]["content"].strip()
            if content.startswith("```"):
                lines = content.split("\n")
                content = "\n".join(lines[1:-1] if lines[-1].strip() == "```" else lines[1:])
            return json.loads(content), None
    except urllib.error.HTTPError as e:
        body = e.read().decode("utf-8", errors="replace")
        return None, f"HTTP {e.code}: {body[:300]}"
    except Exception as e:
        return None, str(e)


@app.route("/api/ai/models", methods=["GET"])
def ai_models():
    conn = get_conn()
    user = get_current_user(conn)
    conn.close()
    if user and user.get("subscription_plan") in EDU_PLANS:
        models = OPENROUTER_MODELS_PAID
    else:
        models = OPENROUTER_MODELS_FREE
    return jsonify([{"id": k, "name": v} for k, v in models.items()])


@app.route("/api/ai/generate", methods=["POST"])
def ai_generate():
    conn = get_conn()
    user = get_current_user(conn)
    conn.close()
    if not user:
        return jsonify({"error": "Требуется авторизация"}), 401
    if not _check_rate_limit(f"ai:{user['id']}", max_requests=10, window_seconds=60):
        return jsonify({"error": "Слишком много запросов к AI. Подождите минуту."}), 429
    data = request.json or {}
    result, error = generate_with_openrouter(
        data.get("task_type", "speed"),
        data.get("language", "python"),
        data.get("difficulty", "easy"),
        data.get("question_type", "output"),
        data.get("model"),
        data.get("custom_prompt", ""),
        user_plan=user.get("subscription_plan", "free"),
    )
    if error:
        return jsonify({"error": error}), 500
    return jsonify(result)


@app.route("/api/ai/generate-quiz", methods=["POST"])
def ai_generate_quiz():
    """Generate quiz questions from teacher-provided text material."""
    conn = get_conn()
    user = get_current_user(conn)
    conn.close()
    if not user:
        return jsonify({"error": "Требуется авторизация"}), 401
    if not _check_rate_limit(f"ai:{user['id']}", max_requests=10, window_seconds=60):
        return jsonify({"error": "Слишком много запросов к AI. Подождите минуту."}), 429
    data = request.json or {}
    material = (data.get("material") or "").strip()
    question_count = min(int(data.get("question_count", 5)), 20)
    question_types = data.get("question_types", ["multiple_choice"])
    if not material:
        return jsonify({"error": "Укажите материал для генерации вопросов"}), 400

    types_str = ", ".join({
        "multiple_choice": "один правильный вариант из 4",
        "multiple_select": "несколько правильных вариантов из 4",
        "text": "текстовый ответ (короткое слово или фраза)"
    }.get(t, t) for t in question_types if t in ("multiple_choice", "multiple_select", "text"))
    if not types_str:
        types_str = "один правильный вариант из 4"

    prompt = (
        f"На основе следующего учебного материала сгенерируй ровно {question_count} вопросов для теста/квиза.\n"
        f"Типы вопросов: {types_str}.\n"
        f"Распредели типы вопросов равномерно по указанным типам.\n\n"
        f"МАТЕРИАЛ:\n{material[:4000]}\n\n"
        f"Верни ТОЛЬКО JSON-массив без markdown, комментариев и пояснений. Каждый элемент:\n"
        f'{{"text":"Текст вопроса","type":"multiple_choice","options":["A","B","C","D"],"correct":0}} '
        f'или {{"text":"...","type":"multiple_select","options":["A","B","C","D"],"correctMulti":[0,2]}} '
        f'или {{"text":"...","type":"text","options":["правильный ответ"],"correct":0}}\n'
        f'Поле "correct" — индекс правильного варианта (0-3) для multiple_choice и text.\n'
        f'Поле "correctMulti" — массив индексов для multiple_select.'
    )

    api_key = DEFAULT_OPENROUTER_KEY
    if not api_key:
        return jsonify({"error": "AI не настроен"}), 500

    is_paid = user.get("subscription_plan") in EDU_PLANS
    model = data.get("model")
    if not is_paid or model not in OPENROUTER_MODELS:
        model = PAID_AI_MODEL if is_paid else FREE_AI_MODEL

    payload = json.dumps({
        "model": model,
        "messages": [{"role": "user", "content": prompt}],
    }).encode("utf-8")
    req = urllib.request.Request(
        "https://openrouter.ai/api/v1/chat/completions",
        data=payload,
        headers={"Authorization": f"Bearer {api_key}", "Content-Type": "application/json"},
    )
    try:
        with urllib.request.urlopen(req, timeout=60) as resp:
            result = json.loads(resp.read().decode("utf-8"))
            content = result["choices"][0]["message"]["content"].strip()
            if content.startswith("```"):
                lines = content.split("\n")
                content = "\n".join(lines[1:-1] if lines[-1].strip() == "```" else lines[1:])
            questions = json.loads(content)
            if not isinstance(questions, list):
                return jsonify({"error": "AI вернул неверный формат"}), 500
            # Normalize fields
            normalized = []
            for q in questions:
                qtype = q.get("type", "multiple_choice")
                item = {
                    "text": q.get("text", ""),
                    "type": qtype,
                    "options": q.get("options", ["", "", "", ""]),
                    "correct": q.get("correct", 0),
                    "correctMulti": q.get("correctMulti", []),
                    "points": 1
                }
                normalized.append(item)
            return jsonify({"questions": normalized})
    except urllib.error.HTTPError as e:
        body = e.read().decode("utf-8", errors="replace")
        return jsonify({"error": f"HTTP {e.code}: {body[:300]}"}), 500
    except Exception as e:
        return jsonify({"error": str(e)}), 500


@app.route("/api/ai/suggest", methods=["POST"])
def ai_suggest():
    conn = get_conn()
    user = get_current_user(conn)
    if not user:
        conn.close()
        return jsonify({"error": "Требуется авторизация"}), 401
    data = request.json or {}
    task_type = data.get("task_type")
    task_data = data.get("task_data")
    if not task_type or not task_data:
        conn.close()
        return jsonify({"error": "Неверные данные"}), 400
    cur = conn.cursor()
    cur.execute(
        "INSERT INTO ai_suggestions (user_id, username, task_type, task_data) VALUES (%s, %s, %s, %s) RETURNING id",
        (user["id"], user["username"], task_type, json.dumps(task_data)),
    )
    sid = cur.fetchone()[0]
    conn.commit(); cur.close(); conn.close()
    return jsonify({"ok": True, "id": sid})


@app.route("/api/admin/suggestions", methods=["GET"])
def list_suggestions():
    conn, user = require_admin()
    if not conn:
        return jsonify({"error": "Только для администратора"}), 403
    cur = conn.cursor()
    cur.execute("SELECT id, username, task_type, task_data, status, created_at FROM ai_suggestions ORDER BY created_at DESC")
    rows = cur.fetchall()
    cur.close(); conn.close()
    return jsonify([{
        "id": r[0], "username": r[1], "task_type": r[2],
        "task_data": r[3], "status": r[4],
        "created_at": r[5].isoformat() if r[5] else None,
    } for r in rows])


@app.route("/api/admin/suggestions/<int:sid>/approve", methods=["POST"])
def approve_suggestion(sid):
    conn, user = require_admin()
    if not conn:
        return jsonify({"error": "Только для администратора"}), 403
    cur = conn.cursor()
    cur.execute("SELECT task_type, task_data, user_id FROM ai_suggestions WHERE id = %s", (sid,))
    row = cur.fetchone()
    if not row:
        cur.close(); conn.close()
        return jsonify({"error": "Не найдено"}), 404
    task_type, task_data, suggestion_user_id = row
    if not isinstance(task_data, dict):
        try:
            task_data = json.loads(task_data) if task_data else {}
        except Exception:
            task_data = {}
    # Allow admin to pass edited task_data before approving (whitelist keys only)
    override = (request.json or {}).get("task_data")
    if override and isinstance(override, dict):
        allowed = {
            "speed": {"question_type", "language", "question_text", "code_snippet", "options", "correct_answer", "difficulty"},
            "typing": {"title", "language", "code_text", "difficulty"},
            "problem": {"title", "description", "difficulty", "languages", "starter_code_python", "starter_code_cpp", "starter_code_sql", "topic", "test_cases"},
        }
        safe_override = {k: v for k, v in override.items() if k in allowed.get(task_type, set())}
        task_data = {**task_data, **safe_override}
    # Validate required fields
    required = {"speed": ["question_text", "correct_answer"], "typing": ["title", "code_text"], "problem": ["title", "description"]}
    for field in required.get(task_type, []):
        if not task_data.get(field):
            cur.close(); conn.close()
            return jsonify({"error": f"Отсутствует обязательное поле: {field}"}), 400
    try:
        if task_type == "speed":
            cur.execute(
                "INSERT INTO speed_questions (question_type, language, question_text, code_snippet, options, correct_answer, difficulty) VALUES (%s,%s,%s,%s,%s,%s,%s)",
                (task_data.get("question_type", "output"), task_data.get("language", "python"),
                 task_data["question_text"], task_data.get("code_snippet", ""),
                 task_data.get("options", []), task_data["correct_answer"], task_data.get("difficulty", "easy")),
            )
        elif task_type == "typing":
            cur.execute(
                "INSERT INTO typing_texts (title, language, code_text, difficulty) VALUES (%s,%s,%s,%s)",
                (task_data["title"], task_data.get("language", "python"), task_data["code_text"], task_data.get("difficulty", "easy")),
            )
        elif task_type == "problem":
            cur.execute(
                "INSERT INTO problems (title, description, difficulty, languages, starter_code_python, starter_code_cpp, topic) VALUES (%s,%s,%s,%s,%s,%s,%s) RETURNING id",
                (task_data["title"], task_data["description"], task_data.get("difficulty", "easy"),
                 task_data.get("languages", ["python", "cpp"]),
                 task_data.get("starter_code_python", ""), task_data.get("starter_code_cpp", ""),
                 task_data.get("topic", "")),
            )
            pid = cur.fetchone()[0]
            for tc in task_data.get("test_cases", []):
                cur.execute(
                    "INSERT INTO test_cases (problem_id, input, expected_output, is_sample) VALUES (%s,%s,%s,%s)",
                    (pid, tc["input"], tc["expected_output"], tc.get("is_sample", False)),
                )
        cur.execute("UPDATE ai_suggestions SET status = 'approved' WHERE id = %s", (sid,))
        _bonus_map = {"problem": 50, "speed": 25}
        _bonus = _bonus_map.get(task_type, 0)
        if suggestion_user_id:
            cur.execute("UPDATE users SET bonus_balance = bonus_balance + %s WHERE id=%s", (_bonus, suggestion_user_id))
        conn.commit()
    except Exception as e:
        conn.rollback()
        cur.close(); conn.close()
        return jsonify({"error": str(e)}), 500
    cur.close(); conn.close()
    return jsonify({"ok": True})


@app.route("/api/admin/suggestions/<int:sid>/reject", methods=["DELETE"])
def reject_suggestion(sid):
    conn, user = require_admin()
    if not conn:
        return jsonify({"error": "Только для администратора"}), 403
    cur = conn.cursor()
    cur.execute("UPDATE ai_suggestions SET status = 'rejected' WHERE id = %s", (sid,))
    conn.commit(); cur.close(); conn.close()
    return jsonify({"ok": True})


# ===== Routes: SQL Schemas =====
@app.route("/api/sql-schemas", methods=["GET"])
def list_sql_schemas():
    conn = get_conn()
    cur = conn.cursor()
    cur.execute("SELECT id, name, description, schema_sql FROM sql_schemas ORDER BY name")
    schemas = [{"id": r[0], "name": r[1], "description": r[2], "schema_sql": r[3], "test_databases": []} for r in cur.fetchall()]
    if schemas:
        ids = [s["id"] for s in schemas]
        cur.execute("SELECT id, schema_id, name, data_sql FROM sql_test_databases WHERE schema_id = ANY(%s) ORDER BY id", (ids,))
        id_to_schema = {s["id"]: s for s in schemas}
        for db_id, schema_id, name, data_sql in cur.fetchall():
            if schema_id in id_to_schema:
                id_to_schema[schema_id]["test_databases"].append({"id": db_id, "name": name, "data_sql": data_sql})
    cur.close(); conn.close()
    return jsonify(schemas)


@app.route("/api/sql-schemas", methods=["POST"])
def create_sql_schema():
    conn, user = require_admin()
    if not conn:
        return jsonify({"error": "Только для администратора"}), 403
    data = request.json
    if not data.get("name") or not data.get("schema_sql"):
        conn.close()
        return jsonify({"error": "name и schema_sql обязательны"}), 400
    cur = conn.cursor()
    cur.execute(
        "INSERT INTO sql_schemas (name, description, schema_sql) VALUES (%s, %s, %s) RETURNING id",
        (data["name"], data.get("description", ""), data["schema_sql"])
    )
    sid = cur.fetchone()[0]
    conn.commit(); cur.close(); conn.close()
    return jsonify({"id": sid}), 201


@app.route("/api/sql-schemas/<int:sid>", methods=["PUT"])
def update_sql_schema(sid):
    conn, user = require_admin()
    if not conn:
        return jsonify({"error": "Только для администратора"}), 403
    data = request.json
    cur = conn.cursor()
    cur.execute(
        "UPDATE sql_schemas SET name=%s, description=%s, schema_sql=%s WHERE id=%s",
        (data["name"], data.get("description", ""), data["schema_sql"], sid)
    )
    conn.commit(); cur.close(); conn.close()
    return jsonify({"ok": True})


@app.route("/api/sql-schemas/<int:sid>", methods=["DELETE"])
def delete_sql_schema(sid):
    conn, user = require_admin()
    if not conn:
        return jsonify({"error": "Только для администратора"}), 403
    cur = conn.cursor()
    cur.execute("DELETE FROM sql_schemas WHERE id=%s", (sid,))
    conn.commit(); cur.close(); conn.close()
    return jsonify({"ok": True})


@app.route("/api/sql-schemas/<int:sid>/databases", methods=["GET"])
def list_test_databases(sid):
    conn = get_conn()
    cur = conn.cursor()
    cur.execute("SELECT id, name, data_sql FROM sql_test_databases WHERE schema_id=%s ORDER BY id", (sid,))
    rows = cur.fetchall()
    cur.close(); conn.close()
    return jsonify([{"id": r[0], "name": r[1], "data_sql": r[2]} for r in rows])


@app.route("/api/sql-schemas/<int:sid>/databases", methods=["POST"])
def create_test_database(sid):
    conn, user = require_admin()
    if not conn:
        return jsonify({"error": "Только для администратора"}), 403
    data = request.json
    if not data.get("name"):
        conn.close()
        return jsonify({"error": "name обязателен"}), 400
    cur = conn.cursor()
    cur.execute(
        "INSERT INTO sql_test_databases (schema_id, name, data_sql) VALUES (%s, %s, %s) RETURNING id",
        (sid, data["name"], data.get("data_sql", ""))
    )
    did = cur.fetchone()[0]
    conn.commit(); cur.close(); conn.close()
    return jsonify({"id": did}), 201


@app.route("/api/sql-schemas/<int:sid>/databases/<int:did>", methods=["PUT"])
def update_test_database(sid, did):
    conn, user = require_admin()
    if not conn:
        return jsonify({"error": "Только для администратора"}), 403
    data = request.json
    cur = conn.cursor()
    cur.execute(
        "UPDATE sql_test_databases SET name=%s, data_sql=%s WHERE id=%s AND schema_id=%s",
        (data["name"], data.get("data_sql", ""), did, sid)
    )
    conn.commit(); cur.close(); conn.close()
    return jsonify({"ok": True})


@app.route("/api/sql-schemas/<int:sid>/databases/<int:did>", methods=["DELETE"])
def delete_test_database(sid, did):
    conn, user = require_admin()
    if not conn:
        return jsonify({"error": "Только для администратора"}), 403
    cur = conn.cursor()
    cur.execute("DELETE FROM sql_test_databases WHERE id=%s AND schema_id=%s", (did, sid))
    conn.commit(); cur.close(); conn.close()
    return jsonify({"ok": True})


# ===== Routes: Subscription =====
@app.route("/api/subscription", methods=["GET"])
def get_subscription():
    conn = get_conn()
    user = get_current_user(conn)
    if not user:
        conn.close()
        return jsonify({"error": "Требуется авторизация"}), 401
    import datetime as _dt
    cur = conn.cursor()
    cur.execute("""
        SELECT u.subscription_plan, s.expires_at, u.trial_ends_at, u.bonus_balance
        FROM users u
        LEFT JOIN subscriptions s ON s.user_id = u.id
        WHERE u.id=%s
        ORDER BY s.created_at DESC NULLS LAST
        LIMIT 1
    """, (user["id"],))
    row = cur.fetchone()
    plan = row[0] if row else "free"
    expires_at = row[1] if row else None
    trial_ends_at = row[2] if row else None
    bonus_balance = row[3] if row else 0
    days_left = None
    if expires_at:
        delta = expires_at.replace(tzinfo=None) - _dt.datetime.utcnow()
        days_left = max(0, delta.days)
    is_trial = False
    if trial_ends_at and trial_ends_at.replace(tzinfo=None) > _dt.datetime.utcnow():
        is_trial = True
    cur.close(); conn.close()
    return jsonify({
        "plan": plan,
        "expires_at": expires_at.isoformat() if expires_at else None,
        "days_left": days_left,
        "is_trial": is_trial,
        "bonus_balance": bonus_balance or 0,
    })

@app.route("/api/subscription/upgrade", methods=["POST"])
def upgrade_subscription():
    """Only admins can directly set plans. Users must pay via /api/payment/create."""
    conn = get_conn()
    user = get_current_user(conn)
    if not user:
        conn.close()
        return jsonify({"error": "Требуется авторизация"}), 401
    if not user.get("is_admin"):
        conn.close()
        return jsonify({"error": "Используйте оплату для смены тарифа"}), 403
    data = request.json or {}
    new_plan = data.get("plan", "free")
    if new_plan not in ("free", "quiz", "education", "corporate"):
        conn.close()
        return jsonify({"error": "Неверный план"}), 400
    target_user_id = data.get("user_id", user["id"])
    cur = conn.cursor()
    cur.execute("UPDATE users SET subscription_plan=%s WHERE id=%s", (new_plan, target_user_id))
    conn.commit(); cur.close(); conn.close()
    return jsonify({"ok": True, "plan": new_plan})


# ===== Routes: T-Bank Payments =====
@app.route("/api/payment/create", methods=["POST"])
def payment_create():
    conn = get_conn()
    user = get_current_user(conn)
    if not user:
        conn.close()
        return jsonify({"error": "Требуется авторизация"}), 401
    if not TBANK_TERMINAL_KEY or not TBANK_PASSWORD:
        conn.close()
        return jsonify({"error": "Платёжная система не настроена. Свяжитесь с администратором."}), 503
    data = request.json
    plan = data.get("plan", "")
    email = data.get("email", "").strip()
    if plan not in PLAN_PRICES:
        conn.close()
        return jsonify({"error": "Неверный план"}), 400
    if not email or "@" not in email:
        conn.close()
        return jsonify({"error": "Укажите email для чека"}), 400

    amount = PLAN_PRICES[plan]
    order_id = f"bc-{user['id']}-{plan}-{secrets.token_hex(6)}"
    description = PLAN_NAMES[plan]
    base_url = request.host_url.rstrip("/")

    receipt = {
        "Email": email,
        "Taxation": "usn_income",
        "Items": [{
            "Name": description[:64],
            "Price": amount,
            "Quantity": 1,
            "Amount": amount,
            "Tax": "none",
            "PaymentMethod": "full_payment",
            "PaymentObject": "payment",
        }]
    }

    params = {
        "TerminalKey": TBANK_TERMINAL_KEY,
        "Amount": amount,
        "OrderId": order_id,
        "Description": description,
        "SuccessURL": f"{base_url}/?payment=success&order_id={order_id}",
        "FailURL": f"{base_url}/?payment=fail",
        "NotificationURL": f"{base_url}/api/payment/notify",
        "Password": TBANK_PASSWORD,
        "Receipt": receipt,
    }
    params["Token"] = tbank_token(params)
    del params["Password"]

    cur = conn.cursor()
    cur.execute(
        "INSERT INTO payment_orders (order_id, user_id, plan, amount, email) VALUES (%s, %s, %s, %s, %s)",
        (order_id, user["id"], plan, amount, email)
    )
    conn.commit(); cur.close(); conn.close()

    result = tbank_call("Init", params)
    if result.get("Success"):
        payment_id = str(result.get("PaymentId", ""))
        # Save PaymentId so we can check status later
        conn2 = get_conn()
        cur2 = conn2.cursor()
        cur2.execute("UPDATE payment_orders SET payment_id=%s WHERE order_id=%s", (payment_id, order_id))
        conn2.commit(); cur2.close(); conn2.close()
        return jsonify({"payment_url": result["PaymentURL"], "order_id": order_id})
    return jsonify({"error": result.get("Message", "Ошибка создания платежа")}), 500


@app.route("/api/payment/verify", methods=["POST"])
def payment_verify():
    """Check payment status via T-Bank GetState and activate subscription."""
    conn = get_conn()
    user = get_current_user(conn)
    if not user:
        conn.close()
        return jsonify({"error": "Не авторизован"}), 401

    data = request.json or {}
    order_id = data.get("order_id", "")

    cur = conn.cursor()
    if order_id:
        cur.execute("SELECT payment_id, plan, status FROM payment_orders WHERE order_id=%s AND user_id=%s",
                    (order_id, user["id"]))
    else:
        # Find most recent pending order for this user
        cur.execute("SELECT payment_id, plan, status FROM payment_orders WHERE user_id=%s ORDER BY created_at DESC LIMIT 1",
                    (user["id"],))
    row = cur.fetchone()
    if not row:
        cur.close(); conn.close()
        return jsonify({"error": "Заказ не найден"}), 404

    payment_id, plan, status = row
    if status == "paid":
        cur.execute("SELECT subscription_plan FROM users WHERE id=%s", (user["id"],))
        cur.close(); conn.close()
        return jsonify({"ok": True, "plan": plan})

    # Ask T-Bank for current status
    if payment_id:
        params = {"TerminalKey": TBANK_TERMINAL_KEY, "PaymentId": payment_id, "Password": TBANK_PASSWORD}
        params["Token"] = tbank_token(params)
        del params["Password"]
        result = tbank_call("GetState", params)
        tbank_status = result.get("Status", "")
        if tbank_status in ("CONFIRMED", "AUTHORIZED"):
            import datetime as _dt
            _days = PLAN_DURATIONS_DAYS.get(plan, 30)
            _exp = _dt.datetime.utcnow() + _dt.timedelta(days=_days)
            # Calculate bonus rubles for remaining days on old plan
            cur.execute("SELECT plan, expires_at FROM subscriptions WHERE user_id=%s ORDER BY created_at DESC LIMIT 1", (user["id"],))
            old_sub = cur.fetchone()
            bonus_rubles = 0
            if old_sub and old_sub[1]:
                old_plan, old_expires = old_sub[0], old_sub[1]
                remaining_delta = old_expires.replace(tzinfo=None) - _dt.datetime.utcnow()
                remaining_days = max(0, remaining_delta.days)
                old_plan_days = PLAN_DURATIONS_DAYS.get(old_plan, 30)
                old_plan_price = PLAN_PRICES.get(old_plan, 0)
                if old_plan_days > 0 and remaining_days > 0:
                    bonus_rubles = int((remaining_days / old_plan_days) * (old_plan_price / 100))
            cur.execute("UPDATE users SET subscription_plan=%s WHERE id=%s", (plan, user["id"]))
            if bonus_rubles > 0:
                cur.execute("UPDATE users SET bonus_balance=bonus_balance+%s WHERE id=%s", (bonus_rubles, user["id"]))
            cur.execute("UPDATE payment_orders SET status='paid' WHERE payment_id=%s", (payment_id,))
            cur.execute("DELETE FROM subscriptions WHERE user_id=%s", (user["id"],))
            cur.execute(
                "INSERT INTO subscriptions (user_id, plan, expires_at) VALUES (%s, %s, %s)",
                (user["id"], plan, _exp)
            )
            conn.commit()
            cur.close(); conn.close()
            return jsonify({"ok": True, "plan": plan, "expires_at": _exp.isoformat(), "bonus_awarded": bonus_rubles})

    cur.close(); conn.close()
    return jsonify({"ok": False, "status": status})


@app.route("/api/payment/notify", methods=["POST"])
def payment_notify():
    data = request.json or {}
    # Verify token
    params = {**data, "Password": TBANK_PASSWORD}
    expected_token = tbank_token(params)
    if data.get("Token", "").lower() != expected_token.lower():
        return jsonify({"ok": False}), 400

    order_id = data.get("OrderId", "")
    payment_id = str(data.get("PaymentId", ""))
    status = data.get("Status", "")

    if status in ("CONFIRMED", "AUTHORIZED"):
        conn = get_conn()
        cur = conn.cursor()
        cur.execute("SELECT user_id, plan FROM payment_orders WHERE order_id=%s AND status='pending'", (order_id,))
        row = cur.fetchone()
        if row:
            uid, plan = row
            import datetime as _dt
            _days = PLAN_DURATIONS_DAYS.get(plan, 30)
            _exp = _dt.datetime.utcnow() + _dt.timedelta(days=_days)
            # Bonus refund for remaining days on old plan
            cur.execute("SELECT plan, expires_at FROM subscriptions WHERE user_id=%s ORDER BY created_at DESC LIMIT 1", (uid,))
            old_sub = cur.fetchone()
            bonus_rubles = 0
            if old_sub and old_sub[1]:
                old_plan, old_expires = old_sub[0], old_sub[1]
                remaining_days = max(0, (old_expires.replace(tzinfo=None) - _dt.datetime.utcnow()).days)
                old_plan_days = PLAN_DURATIONS_DAYS.get(old_plan, 30)
                old_plan_price = PLAN_PRICES.get(old_plan, 0)
                if old_plan_days > 0 and remaining_days > 0:
                    bonus_rubles = int((remaining_days / old_plan_days) * (old_plan_price / 100))
            cur.execute("UPDATE users SET subscription_plan=%s WHERE id=%s", (plan, uid))
            if bonus_rubles > 0:
                cur.execute("UPDATE users SET bonus_balance=bonus_balance+%s WHERE id=%s", (bonus_rubles, uid))
            cur.execute(
                "UPDATE payment_orders SET status='paid', payment_id=%s WHERE order_id=%s",
                (payment_id, order_id)
            )
            cur.execute("DELETE FROM subscriptions WHERE user_id=%s", (uid,))
            cur.execute(
                "INSERT INTO subscriptions (user_id, plan, expires_at) VALUES (%s, %s, %s)",
                (uid, plan, _exp)
            )
            conn.commit()
        cur.close(); conn.close()

    elif status in ("REFUNDED", "PARTIAL_REFUNDED", "REVERSED", "CANCELED"):
        conn = get_conn()
        cur = conn.cursor()
        cur.execute("SELECT user_id FROM payment_orders WHERE payment_id=%s OR order_id=%s", (payment_id, order_id))
        row = cur.fetchone()
        if row:
            uid = row[0]
            cur.execute("UPDATE users SET subscription_plan='free' WHERE id=%s", (uid,))
            cur.execute("UPDATE payment_orders SET status='refunded' WHERE payment_id=%s OR order_id=%s", (payment_id, order_id))
            conn.commit()
        cur.close(); conn.close()

    return "OK", 200


# ===== Routes: Gamification =====
@app.route("/api/gamification", methods=["GET"])
def get_gamification():
    conn = get_conn()
    user = get_current_user(conn)
    if not user:
        conn.close()
        return jsonify({"error": "Требуется авторизация"}), 401
    import datetime
    uid = user["id"]
    cur = conn.cursor()
    # Streak
    cur.execute("SELECT current_streak, max_streak, last_activity_date FROM user_streaks WHERE user_id=%s", (uid,))
    streak_row = cur.fetchone()
    streak = {"current": 0, "max": 0, "last_date": None}
    if streak_row:
        streak = {"current": streak_row[0], "max": streak_row[1], "last_date": str(streak_row[2]) if streak_row[2] else None}
    # Achievements
    cur.execute("SELECT achievement_type, unlocked_at FROM achievements WHERE user_id=%s ORDER BY unlocked_at", (uid,))
    achievements = [{"type": r[0], "unlocked_at": str(r[1])} for r in cur.fetchall()]
    # Monthly score
    today = datetime.date.today()
    cur.execute("SELECT score FROM monthly_scores WHERE user_id=%s AND year=%s AND month=%s", (uid, today.year, today.month))
    ms_row = cur.fetchone()
    monthly_score = ms_row[0] if ms_row else 0
    # Total score (all time)
    cur.execute("SELECT COALESCE(SUM(score),0) FROM monthly_scores WHERE user_id=%s", (uid,))
    total_score = cur.fetchone()[0]
    cur.close(); conn.close()
    return jsonify({"streak": streak, "achievements": achievements, "monthly_score": monthly_score, "total_score": total_score})


@app.route("/api/activity", methods=["GET"])
def get_activity():
    conn = get_conn()
    user = get_current_user(conn)
    if not user:
        conn.close()
        return jsonify({"error": "Требуется авторизация"}), 401
    import datetime
    uid = user["id"]
    cur = conn.cursor()
    cur.execute("""
        SELECT DATE(created_at) as day, COUNT(*) as count
        FROM submissions
        WHERE user_id=%s AND created_at >= NOW() - INTERVAL '90 days'
        GROUP BY DATE(created_at)
        ORDER BY day
    """, (uid,))
    rows = cur.fetchall()
    activity = {str(r[0]): r[1] for r in rows}
    cur.close(); conn.close()
    return jsonify(activity)


@app.route("/api/leaderboard", methods=["GET"])
def get_leaderboard():
    import datetime
    today = datetime.date.today()
    year = request.args.get("year", today.year, type=int)
    month = request.args.get("month", today.month, type=int)
    class_id = request.args.get("class_id", type=int)
    conn = get_conn()
    cur = conn.cursor()
    if class_id:
        cur.execute("""
            SELECT u.username, ms.score, ms.user_id
            FROM monthly_scores ms
            JOIN users u ON u.id = ms.user_id
            WHERE ms.year=%s AND ms.month=%s
              AND (ms.user_id IN (SELECT teacher_id FROM classes WHERE id=%s)
                   OR ms.user_id IN (SELECT student_id FROM class_members WHERE class_id=%s))
            ORDER BY ms.score DESC LIMIT 50
        """, (year, month, class_id, class_id))
    else:
        cur.execute("""
            SELECT u.username, ms.score, ms.user_id
            FROM monthly_scores ms
            JOIN users u ON u.id = ms.user_id
            WHERE ms.year=%s AND ms.month=%s
            ORDER BY ms.score DESC LIMIT 50
        """, (year, month))
    rows = cur.fetchall()
    cur.close(); conn.close()
    return jsonify([{"rank": i+1, "username": r[0], "score": r[1], "user_id": r[2]} for i, r in enumerate(rows)])


# ===== Routes: Classes (Education) =====
@app.route("/api/classes", methods=["GET"])
def list_classes():
    conn = get_conn()
    user = get_current_user(conn)
    if not user:
        conn.close()
        return jsonify({"error": "Требуется авторизация"}), 401
    cur = conn.cursor()
    # Teacher: own classes; Student: joined classes
    cur.execute("""
        SELECT c.id, c.name, c.join_code, c.max_students, c.created_at,
               (SELECT COUNT(*) FROM class_members cm WHERE cm.class_id = c.id) as member_count,
               c.teacher_id = %s as is_owner
        FROM classes c
        WHERE c.teacher_id = %s
           OR EXISTS (SELECT 1 FROM class_members cm WHERE cm.class_id = c.id AND cm.student_id = %s)
        ORDER BY c.created_at DESC
    """, (user["id"], user["id"], user["id"]))
    rows = cur.fetchall()
    cur.close(); conn.close()
    return jsonify([{
        "id": r[0], "name": r[1], "join_code": r[2], "max_students": r[3],
        "created_at": str(r[4]), "member_count": r[5], "is_owner": r[6]
    } for r in rows])


@app.route("/api/classes", methods=["POST"])
def create_class():
    conn = get_conn()
    user = get_current_user(conn)
    if not user:
        conn.close()
        return jsonify({"error": "Требуется авторизация"}), 401
    cur = conn.cursor()
    cur.execute("SELECT subscription_plan FROM users WHERE id=%s", (user["id"],))
    plan = cur.fetchone()[0]
    if plan not in ("education", "education_year", "corporate", "corporate_year") and not user.get("is_admin"):
        cur.close(); conn.close()
        return jsonify({"error": "Требуется подписка Education или Corporate"}), 403
    # Count existing classes
    cur.execute("SELECT COUNT(*) FROM classes WHERE teacher_id=%s", (user["id"],))
    class_count = cur.fetchone()[0]
    if class_count >= 10 and not user.get("is_admin"):
        cur.close(); conn.close()
        return jsonify({"error": "Максимум 10 классов"}), 403
    data = request.json
    name = (data.get("name") or "").strip()
    if not name:
        cur.close(); conn.close()
        return jsonify({"error": "Название обязательно"}), 400
    join_code = secrets.token_hex(4).upper()
    cur.execute("INSERT INTO classes (teacher_id, name, join_code) VALUES (%s, %s, %s) RETURNING id",
                (user["id"], name, join_code))
    cid = cur.fetchone()[0]
    conn.commit(); cur.close(); conn.close()
    return jsonify({"id": cid, "join_code": join_code}), 201


@app.route("/api/classes/<int:cid>", methods=["GET"])
def get_class(cid):
    conn = get_conn()
    user = get_current_user(conn)
    if not user:
        conn.close()
        return jsonify({"error": "Требуется авторизация"}), 401
    cur = conn.cursor()
    cur.execute("SELECT id, name, join_code, max_students, created_at, teacher_id FROM classes WHERE id=%s", (cid,))
    row = cur.fetchone()
    if not row:
        cur.close(); conn.close()
        return jsonify({"error": "Не найден"}), 404
    is_owner = row[5] == user["id"]
    # members
    cur.execute("""
        SELECT u.id, u.username, cm.joined_at FROM class_members cm
        JOIN users u ON u.id = cm.student_id
        WHERE cm.class_id=%s ORDER BY cm.joined_at
    """, (cid,))
    members = [{"id": r[0], "username": r[1], "joined_at": str(r[2])} for r in cur.fetchall()]
    cur.close(); conn.close()
    return jsonify({
        "id": row[0], "name": row[1], "join_code": row[2] if is_owner else None,
        "max_students": row[3], "created_at": str(row[4]), "is_owner": is_owner, "members": members
    })


@app.route("/api/classes/<int:cid>", methods=["DELETE"])
def delete_class(cid):
    conn = get_conn()
    user = get_current_user(conn)
    if not user:
        conn.close()
        return jsonify({"error": "Требуется авторизация"}), 401
    cur = conn.cursor()
    cur.execute("SELECT teacher_id FROM classes WHERE id=%s", (cid,))
    row = cur.fetchone()
    if not row or row[0] != user["id"]:
        cur.close(); conn.close()
        return jsonify({"error": "Нет доступа"}), 403
    cur.execute("DELETE FROM classes WHERE id=%s", (cid,))
    conn.commit(); cur.close(); conn.close()
    return jsonify({"ok": True})


@app.route("/api/classes/join", methods=["POST"])
def join_class():
    conn = get_conn()
    user = get_current_user(conn)
    if not user:
        conn.close()
        return jsonify({"error": "Требуется авторизация"}), 401
    data = request.json or {}
    code = (data.get("join_code") or "").strip().upper()
    cur = conn.cursor()
    cur.execute("SELECT id, max_students FROM classes WHERE join_code=%s", (code,))
    row = cur.fetchone()
    if not row:
        cur.close(); conn.close()
        return jsonify({"error": "Неверный код класса"}), 404
    cid, max_s = row
    cur.execute("SELECT COUNT(*) FROM class_members WHERE class_id=%s", (cid,))
    if cur.fetchone()[0] >= max_s:
        cur.close(); conn.close()
        return jsonify({"error": "Класс заполнен"}), 400
    try:
        cur.execute("INSERT INTO class_members (class_id, student_id) VALUES (%s, %s)", (cid, user["id"]))
        conn.commit()
        cur.close(); conn.close()
        return jsonify({"ok": True, "class_id": cid})
    except Exception:
        conn.rollback()
        cur.close(); conn.close()
        return jsonify({"error": "Вы уже состоите в этом классе или произошла ошибка"}), 400


@app.route("/api/classes/<int:cid>/members/<int:uid>", methods=["DELETE"])
def remove_class_member(cid, uid):
    conn = get_conn()
    user = get_current_user(conn)
    if not user:
        conn.close()
        return jsonify({"error": "Требуется авторизация"}), 401
    cur = conn.cursor()
    cur.execute("SELECT teacher_id FROM classes WHERE id=%s", (cid,))
    row = cur.fetchone()
    if not row or (row[0] != user["id"] and uid != user["id"]):
        cur.close(); conn.close()
        return jsonify({"error": "Нет доступа"}), 403
    cur.execute("DELETE FROM class_members WHERE class_id=%s AND student_id=%s", (cid, uid))
    conn.commit(); cur.close(); conn.close()
    return jsonify({"ok": True})


@app.route("/api/classes/<int:cid>/homework", methods=["GET"])
def list_homework(cid):
    conn = get_conn()
    user = get_current_user(conn)
    if not user:
        conn.close()
        return jsonify({"error": "Требуется авторизация"}), 401
    cur = conn.cursor()
    cur.execute("""
        SELECT 1 FROM classes WHERE id=%s AND teacher_id=%s
        UNION SELECT 1 FROM class_members WHERE class_id=%s AND student_id=%s
    """, (cid, user["id"], cid, user["id"]))
    if not cur.fetchone() and not user.get("is_admin"):
        cur.close(); conn.close()
        return jsonify({"error": "Нет доступа"}), 403
    cur.execute(
        "SELECT id, title, problem_ids, deadline, created_at, speed_question_ids FROM homeworks WHERE class_id=%s ORDER BY created_at DESC",
        (cid,)
    )
    rows = cur.fetchall()
    cur.close(); conn.close()
    return jsonify([{
        "id": r[0], "title": r[1], "problem_ids": r[2] or [],
        "deadline": str(r[3]) if r[3] else None, "created_at": str(r[4]),
        "speed_question_ids": r[5] or [],
    } for r in rows])


@app.route("/api/classes/<int:cid>/homework", methods=["POST"])
def create_homework(cid):
    conn = get_conn()
    user = get_current_user(conn)
    if not user:
        conn.close()
        return jsonify({"error": "Требуется авторизация"}), 401
    cur = conn.cursor()
    cur.execute("SELECT subscription_plan FROM users WHERE id=%s", (user["id"],))
    plan_row = cur.fetchone()
    plan = plan_row[0] if plan_row else "free"
    if plan not in ("education", "education_year", "corporate", "corporate_year") and not user.get("is_admin"):
        cur.close(); conn.close()
        return jsonify({"error": "Требуется подписка Education или Corporate"}), 403
    cur.execute("SELECT id FROM classes WHERE id=%s AND teacher_id=%s", (cid, user["id"]))
    if not cur.fetchone() and not user.get("is_admin"):
        cur.close(); conn.close()
        return jsonify({"error": "Нет доступа"}), 403
    data = request.json or {}
    title = (data.get("title") or "").strip()
    if not title:
        cur.close(); conn.close()
        return jsonify({"error": "Укажите название"}), 400
    problem_ids = data.get("problem_ids", [])
    speed_question_ids = data.get("speed_question_ids", [])
    if not problem_ids and not speed_question_ids:
        cur.close(); conn.close()
        return jsonify({"error": "Добавьте хотя бы одну задачу или вопрос Speed Round"}), 400
    deadline = data.get("deadline") or None
    cur.execute(
        "INSERT INTO homeworks (class_id, teacher_id, title, problem_ids, speed_question_ids, deadline) VALUES (%s,%s,%s,%s,%s,%s) RETURNING id",
        (cid, user["id"], title, problem_ids, speed_question_ids, deadline)
    )
    hw_id = cur.fetchone()[0]
    conn.commit(); cur.close(); conn.close()
    return jsonify({"id": hw_id, "ok": True}), 201


@app.route("/api/classes/<int:cid>/progress", methods=["GET"])
def class_progress(cid):
    conn = get_conn()
    user = get_current_user(conn)
    if not user:
        conn.close()
        return jsonify({"error": "Требуется авторизация"}), 401
    cur = conn.cursor()
    cur.execute("SELECT id FROM classes WHERE id=%s AND teacher_id=%s", (cid, user["id"]))
    if not cur.fetchone() and not user.get("is_admin"):
        cur.close(); conn.close()
        return jsonify({"error": "Нет доступа"}), 403
    cur.execute("""
        SELECT u.id, u.username,
            COUNT(DISTINCT CASE WHEN s.status='accepted' THEN s.problem_id END) as solved,
            COUNT(DISTINCT s.problem_id) as attempted
        FROM class_members cm
        JOIN users u ON u.id = cm.student_id
        LEFT JOIN submissions s ON s.user_id = cm.student_id
        WHERE cm.class_id = %s
        GROUP BY u.id, u.username
        ORDER BY solved DESC, u.username
    """, (cid,))
    rows = cur.fetchall()
    cur.execute("SELECT COUNT(*) FROM problems")
    total = cur.fetchone()[0]
    cur.close(); conn.close()
    return jsonify([{
        "user_id": r[0], "username": r[1],
        "solved": r[2] or 0, "attempted": r[3] or 0, "total_problems": total
    } for r in rows])


@app.route("/api/classes/<int:cid>/cheat-events", methods=["GET"])
def class_cheat_events(cid):
    conn = get_conn()
    user = get_current_user(conn)
    if not user:
        conn.close()
        return jsonify({"error": "Требуется авторизация"}), 401
    cur = conn.cursor()
    cur.execute("SELECT id FROM classes WHERE id=%s AND teacher_id=%s", (cid, user["id"]))
    if not cur.fetchone() and not user.get("is_admin"):
        cur.close(); conn.close()
        return jsonify({"error": "Нет доступа"}), 403
    cur.execute("""
        SELECT u.id, u.username,
            json_agg(json_build_object(
                'event_type', ce.event_type,
                'details', ce.details,
                'created_at', ce.created_at,
                'problem_id', ce.problem_id
            ) ORDER BY ce.created_at DESC) as events
        FROM class_members cm
        JOIN users u ON u.id = cm.student_id
        JOIN cheat_events ce ON ce.user_id = cm.student_id
        WHERE cm.class_id = %s
        GROUP BY u.id, u.username
        ORDER BY COUNT(ce.id) DESC
    """, (cid,))
    rows = cur.fetchall()
    cur.close(); conn.close()
    result = []
    for r in rows:
        events = []
        for e in (r[2] or []):
            ev = dict(e)
            if hasattr(ev.get("created_at"), "isoformat"):
                ev["created_at"] = ev["created_at"].isoformat()
            else:
                ev["created_at"] = str(ev.get("created_at", ""))
            events.append(ev)
        result.append({"user_id": r[0], "username": r[1], "events": events})
    return jsonify(result)


@app.route("/api/interviews/<int:iid>/events", methods=["GET"])
def interview_events(iid):
    conn = get_conn()
    user = get_current_user(conn)
    if not user:
        conn.close()
        return jsonify({"error": "Требуется авторизация"}), 401
    cur = conn.cursor()
    cur.execute("SELECT access_token FROM interview_sessions WHERE id=%s AND interviewer_id=%s", (iid, user["id"]))
    row = cur.fetchone()
    if not row and not user.get("is_admin"):
        cur.close(); conn.close()
        return jsonify({"error": "Нет доступа"}), 403
    if row:
        token = row[0]
    else:
        cur.execute("SELECT access_token FROM interview_sessions WHERE id=%s", (iid,))
        r2 = cur.fetchone()
        token = r2[0] if r2 else None
    if not token:
        cur.close(); conn.close()
        return jsonify([])
    cur.execute(
        "SELECT event_type, details, created_at FROM cheat_events WHERE session_token=%s ORDER BY created_at ASC",
        (token,)
    )
    rows = cur.fetchall()
    cur.close(); conn.close()
    return jsonify([{"event_type": r[0], "details": r[1], "created_at": str(r[2])} for r in rows])


# ===== Routes: Problem Sets =====
@app.route("/api/problem-sets", methods=["GET"])
def list_problem_sets():
    conn = get_conn()
    user = get_current_user(conn)
    if not user:
        conn.close()
        return jsonify({"error": "Требуется авторизация"}), 401
    cur = conn.cursor()
    cur.execute("""
        SELECT ps.id, ps.name, ps.description, ps.is_private, ps.task_type,
               ps.class_id, c.name as class_name, ps.owner_id,
               (SELECT COUNT(*) FROM problem_set_items psi WHERE psi.set_id = ps.id) as problem_count
        FROM problem_sets ps
        LEFT JOIN classes c ON c.id = ps.class_id
        WHERE ps.owner_id = %s OR (NOT ps.is_private)
           OR EXISTS (SELECT 1 FROM class_members cm WHERE cm.class_id = ps.class_id AND cm.student_id = %s)
        ORDER BY ps.created_at DESC
    """, (user["id"], user["id"]))
    rows = cur.fetchall()
    cur.close(); conn.close()
    return jsonify([{
        "id": r[0], "name": r[1], "description": r[2], "is_private": r[3],
        "task_type": r[4], "class_id": r[5], "class_name": r[6],
        "is_owner": r[7] == user["id"], "problem_count": r[8]
    } for r in rows])


@app.route("/api/problem-sets", methods=["POST"])
def create_problem_set():
    conn = get_conn()
    user = get_current_user(conn)
    if not user:
        conn.close()
        return jsonify({"error": "Требуется авторизация"}), 401
    cur = conn.cursor()
    cur.execute("SELECT subscription_plan FROM users WHERE id=%s", (user["id"],))
    plan_row = cur.fetchone()
    plan = plan_row[0] if plan_row else "free"
    if plan not in ("education", "education_year", "corporate", "corporate_year") and not user.get("is_admin"):
        cur.close(); conn.close()
        return jsonify({"error": "Требуется подписка Education или Corporate"}), 403
    data = request.json
    cur.execute("INSERT INTO problem_sets (owner_id, class_id, name, description, is_private, task_type) VALUES (%s,%s,%s,%s,%s,%s) RETURNING id",
                (user["id"], data.get("class_id"), data.get("name","Набор"),
                 data.get("description",""), data.get("is_private", False), data.get("task_type","")))
    psid = cur.fetchone()[0]
    for pid in data.get("problem_ids", []):
        cur.execute("INSERT INTO problem_set_items (set_id, problem_id) VALUES (%s,%s) ON CONFLICT DO NOTHING", (psid, pid))
    conn.commit(); cur.close(); conn.close()
    return jsonify({"id": psid}), 201


@app.route("/api/problem-sets/<int:psid>", methods=["PUT"])
def update_problem_set(psid):
    conn = get_conn()
    user = get_current_user(conn)
    if not user:
        conn.close()
        return jsonify({"error": "Требуется авторизация"}), 401
    cur = conn.cursor()
    cur.execute("SELECT owner_id FROM problem_sets WHERE id=%s", (psid,))
    row = cur.fetchone()
    if not row or row[0] != user["id"]:
        cur.close(); conn.close()
        return jsonify({"error": "Нет доступа"}), 403
    data = request.json
    cur.execute("UPDATE problem_sets SET name=%s, description=%s, is_private=%s, task_type=%s, class_id=%s WHERE id=%s",
                (data.get("name"), data.get("description",""), data.get("is_private",False),
                 data.get("task_type",""), data.get("class_id"), psid))
    if "problem_ids" in data:
        cur.execute("DELETE FROM problem_set_items WHERE set_id=%s", (psid,))
        for pid in data["problem_ids"]:
            cur.execute("INSERT INTO problem_set_items (set_id, problem_id) VALUES (%s,%s) ON CONFLICT DO NOTHING", (psid, pid))
    conn.commit(); cur.close(); conn.close()
    return jsonify({"ok": True})


@app.route("/api/problem-sets/<int:psid>", methods=["DELETE"])
def delete_problem_set(psid):
    conn = get_conn()
    user = get_current_user(conn)
    if not user:
        conn.close()
        return jsonify({"error": "Требуется авторизация"}), 401
    cur = conn.cursor()
    cur.execute("SELECT owner_id FROM problem_sets WHERE id=%s", (psid,))
    row = cur.fetchone()
    if not row or row[0] != user["id"]:
        cur.close(); conn.close()
        return jsonify({"error": "Нет доступа"}), 403
    cur.execute("DELETE FROM problem_sets WHERE id=%s", (psid,))
    conn.commit(); cur.close(); conn.close()
    return jsonify({"ok": True})


# ===== Routes: Cheat Events =====
@app.route("/api/cheat-events", methods=["POST"])
def log_cheat_event():
    conn = get_conn()
    data = request.json or {}
    user = get_current_user(conn)
    session_token = data.get("session_token")
    cur = conn.cursor()
    uid = None
    if user:
        uid = user["id"]
    elif session_token:
        # Allow interview candidates (no account) to log cheat events via valid token
        cur.execute("SELECT id FROM interview_sessions WHERE access_token=%s AND status='active'", (session_token,))
        if not cur.fetchone():
            cur.close(); conn.close()
            return jsonify({"ok": True})  # silently drop invalid token events
    else:
        cur.close(); conn.close()
        return jsonify({"error": "Требуется авторизация"}), 401
    event_type = (data.get("event_type") or "unknown")[:50]
    cur.execute(
        "INSERT INTO cheat_events (user_id, problem_id, session_token, event_type, details) VALUES (%s,%s,%s,%s,%s)",
        (uid, data.get("problem_id"), session_token, event_type, json.dumps(data.get("details", {})))
    )
    conn.commit(); cur.close(); conn.close()
    return jsonify({"ok": True})


@app.route("/api/cheat-events", methods=["GET"])
def get_cheat_events():
    conn = get_conn()
    user = get_current_user(conn)
    if not user:
        conn.close()
        return jsonify({"error": "Требуется авторизация"}), 401
    cur = conn.cursor()
    uid_filter = request.args.get("user_id", type=int)
    pid_filter = request.args.get("problem_id", type=int)
    tok_filter = request.args.get("session_token")
    conditions = []
    params = []
    if uid_filter and (user.get("is_admin") or uid_filter == user["id"]):
        conditions.append("ce.user_id=%s"); params.append(uid_filter)
    elif not user.get("is_admin"):
        conditions.append("ce.user_id=%s"); params.append(user["id"])
    if pid_filter:
        conditions.append("ce.problem_id=%s"); params.append(pid_filter)
    if tok_filter:
        conditions.append("ce.session_token=%s"); params.append(tok_filter)
    where = ("WHERE " + " AND ".join(conditions)) if conditions else ""
    cur.execute(f"SELECT ce.id, u.username, ce.problem_id, ce.event_type, ce.details, ce.created_at, ce.session_token FROM cheat_events ce JOIN users u ON u.id=ce.user_id {where} ORDER BY ce.created_at DESC LIMIT 200", params)
    rows = cur.fetchall()
    cur.close(); conn.close()
    return jsonify([{"id":r[0],"username":r[1],"problem_id":r[2],"event_type":r[3],"details":r[4],"created_at":str(r[5]),"session_token":r[6]} for r in rows])


# ===== Routes: Interview Sessions =====
@app.route("/api/interviews", methods=["GET"])
def list_interviews():
    conn = get_conn()
    user = get_current_user(conn)
    if not user:
        conn.close()
        return jsonify({"error": "Требуется авторизация"}), 401
    cur = conn.cursor()
    cur.execute("""
        SELECT id, candidate_email, candidate_name, problem_ids, access_token, status, anti_cheat, created_at, started_at, completed_at
        FROM interview_sessions WHERE interviewer_id=%s ORDER BY created_at DESC
    """, (user["id"],))
    rows = cur.fetchall()
    cur.close(); conn.close()
    return jsonify([{
        "id":r[0],"candidate_email":r[1],"candidate_name":r[2],"problem_ids":r[3],
        "access_token":r[4],"status":r[5],"anti_cheat":r[6],
        "created_at":str(r[7]),"started_at":str(r[8]) if r[8] else None,
        "completed_at":str(r[9]) if r[9] else None
    } for r in rows])


@app.route("/api/interviews", methods=["POST"])
def create_interview():
    conn = get_conn()
    user = get_current_user(conn)
    if not user:
        conn.close()
        return jsonify({"error": "Требуется авторизация"}), 401
    cur = conn.cursor()
    cur.execute("SELECT subscription_plan FROM users WHERE id=%s", (user["id"],))
    plan = cur.fetchone()[0]
    if plan not in ("corporate", "corporate_year") and not user.get("is_admin"):
        cur.close(); conn.close()
        return jsonify({"error": "Требуется подписка Corporate"}), 403
    data = request.json
    token = secrets.token_urlsafe(24)
    cur.execute("""
        INSERT INTO interview_sessions (interviewer_id, candidate_email, candidate_name, problem_ids, access_token, anti_cheat)
        VALUES (%s,%s,%s,%s,%s,%s) RETURNING id
    """, (user["id"], data.get("candidate_email",""), data.get("candidate_name",""),
          data.get("problem_ids",[]), token, data.get("anti_cheat", True)))
    iid = cur.fetchone()[0]
    conn.commit(); cur.close(); conn.close()
    return jsonify({"id": iid, "access_token": token}), 201


@app.route("/api/interviews/session/<token>", methods=["GET"])
def get_interview_by_token(token):
    conn = get_conn()
    cur = conn.cursor()
    cur.execute("""
        SELECT id, candidate_email, candidate_name, problem_ids, status, anti_cheat, started_at
        FROM interview_sessions WHERE access_token=%s
    """, (token,))
    row = cur.fetchone()
    if not row:
        cur.close(); conn.close()
        return jsonify({"error": "Сессия не найдена"}), 404
    # Start session if pending
    if row[4] == "pending":
        cur.execute("UPDATE interview_sessions SET status='active', started_at=NOW() WHERE access_token=%s", (token,))
        conn.commit()
    # Get problems
    problem_ids = row[3] or []
    problems = []
    for pid in problem_ids:
        cur.execute("SELECT id, title, description, languages, starter_code_python, starter_code_cpp, starter_code_sql, schema_sql, schema_id FROM problems WHERE id=%s", (pid,))
        pr = cur.fetchone()
        if pr:
            schema_sql = pr[7] or ""
            schema_id = pr[8]
            # For schema_id-based SQL problems, build schema from sql_schemas table
            if not schema_sql and schema_id:
                cur.execute("SELECT schema_sql FROM sql_schemas WHERE id=%s", (schema_id,))
                schema_row = cur.fetchone()
                if schema_row:
                    schema_sql = schema_row[0] or ""
            problems.append({"id":pr[0],"title":pr[1],"description":pr[2],"languages":pr[3],
                             "starter_code_python":pr[4],"starter_code_cpp":pr[5],
                             "starter_code_sql":pr[6],"schema_sql":schema_sql,"schema_id":schema_id})
    cur.close(); conn.close()
    return jsonify({"id":row[0],"candidate_email":row[1],"candidate_name":row[2],
                    "status":"active","anti_cheat":row[5],"problems":problems,"token":token})


@app.route("/api/interviews/<int:iid>/complete", methods=["POST"])
def complete_interview(iid):
    conn = get_conn()
    cur = conn.cursor()
    # Allow by token or by owner
    token = request.json.get("token") if request.json else None
    if token:
        cur.execute("UPDATE interview_sessions SET status='completed', completed_at=NOW() WHERE id=%s AND access_token=%s", (iid, token))
    else:
        user = get_current_user(conn)
        if not user:
            cur.close(); conn.close()
            return jsonify({"error": "Нет доступа"}), 403
        cur.execute("UPDATE interview_sessions SET status='completed', completed_at=NOW() WHERE id=%s AND interviewer_id=%s", (iid, user["id"]))
    conn.commit(); cur.close(); conn.close()
    return jsonify({"ok": True})


@app.route("/api/interviews/<int:iid>", methods=["DELETE"])
def delete_interview(iid):
    conn = get_conn()
    user = get_current_user(conn)
    if not user:
        conn.close()
        return jsonify({"error": "Требуется авторизация"}), 401
    cur = conn.cursor()
    cur.execute("DELETE FROM interview_sessions WHERE id=%s AND interviewer_id=%s", (iid, user["id"]))
    conn.commit(); cur.close(); conn.close()
    return jsonify({"ok": True})


@app.route("/api/interviews/session/<token>/submit", methods=["POST"])
def interview_submit(token):
    ip = request.remote_addr or "unknown"
    if not _check_rate_limit(f"interview_submit:{token}", max_requests=20, window_seconds=60):
        return jsonify({"error": "Слишком много отправок. Подождите минуту."}), 429
    conn = get_conn()
    cur = conn.cursor()
    cur.execute("SELECT id, problem_ids, status, anti_cheat FROM interview_sessions WHERE access_token=%s", (token,))
    row = cur.fetchone()
    if not row:
        cur.close(); conn.close()
        return jsonify({"error": "Сессия не найдена"}), 404
    if row[2] == "completed":
        cur.close(); conn.close()
        return jsonify({"error": "Сессия завершена"}), 403
    data = request.json or {}
    pid, language, code = data.get("problem_id"), data.get("language"), data.get("code", "")
    if not pid or not language:
        cur.close(); conn.close()
        return jsonify({"error": "Неверные данные"}), 400
    if len(code) > 65536:
        cur.close(); conn.close()
        return jsonify({"error": "Код слишком большой (максимум 64 КБ)"}), 400
    # Verify problem belongs to this session
    if pid not in (row[1] or []):
        cur.close(); conn.close()
        return jsonify({"error": "Задача не входит в эту сессию"}), 403
    cur.execute("SELECT schema_sql, schema_id FROM problems WHERE id=%s", (pid,))
    prob_row = cur.fetchone()
    base_schema_sql = (prob_row[0] or "") if prob_row else ""
    prob_schema_id = prob_row[1] if prob_row else None
    cur.execute("SELECT id, input, expected_output, test_db_id FROM test_cases WHERE problem_id=%s ORDER BY id", (pid,))
    test_cases = cur.fetchall()
    results, all_passed = [], True
    for tc in test_cases:
        tc_id, tc_input, expected, test_db_id = tc
        if test_db_id and prob_schema_id:
            schema_sql = _build_schema_for_run(cur, prob_schema_id, test_db_id)
        else:
            schema_sql = base_schema_sql
        result = run_code(language, code, tc_input, schema_sql)
        actual = result.get("stdout", "").rstrip()
        expected_clean = expected.rstrip()
        passed = actual == expected_clean and result.get("exit_code") == 0
        if not passed: all_passed = False
        results.append({"test_id": tc_id, "passed": passed, "input": tc_input, "expected": expected_clean, "actual": actual, "stderr": result.get("stderr", ""), "compile_error": result.get("compile_error", ""), "time_ms": result.get("time_ms")})
    status = "accepted" if all_passed else "wrong_answer"
    # Store submission linked to session token (no user_id)
    cur.execute(
        "INSERT INTO submissions (problem_id, language, code, status, results, session_token) VALUES (%s, %s, %s, %s, %s, %s) RETURNING id",
        (pid, language, code, status, json.dumps(results), token)
    )
    sub_id = cur.fetchone()[0]
    conn.commit(); cur.close(); conn.close()
    return jsonify({"id": sub_id, "status": status, "results": results, "all_passed": all_passed})


# ===== Routes: Homework delete + exam mode =====

@app.route("/api/classes/<int:cid>/homework/<int:hwid>", methods=["DELETE"])
def delete_homework(cid, hwid):
    conn = get_conn()
    user = get_current_user(conn)
    if not user:
        conn.close()
        return jsonify({"error": "Требуется авторизация"}), 401
    cur = conn.cursor()
    cur.execute("SELECT teacher_id FROM homeworks WHERE id=%s AND class_id=%s", (hwid, cid))
    row = cur.fetchone()
    if not row or (row[0] != user["id"] and not user.get("is_admin")):
        cur.close(); conn.close()
        return jsonify({"error": "Нет доступа"}), 403
    cur.execute("DELETE FROM homeworks WHERE id=%s", (hwid,))
    conn.commit(); cur.close(); conn.close()
    return jsonify({"ok": True})


@app.route("/api/classes/<int:cid>/activity", methods=["GET"])
def class_activity(cid):
    """Heatmap: daily solved count per student for last 30 days."""
    conn = get_conn()
    user = get_current_user(conn)
    if not user:
        conn.close()
        return jsonify({"error": "Требуется авторизация"}), 401
    cur = conn.cursor()
    cur.execute("SELECT id FROM classes WHERE id=%s AND teacher_id=%s", (cid, user["id"]))
    if not cur.fetchone() and not user.get("is_admin"):
        cur.close(); conn.close()
        return jsonify({"error": "Нет доступа"}), 403
    cur.execute("""
        SELECT u.id, u.username,
               DATE(s.created_at) as day,
               COUNT(DISTINCT CASE WHEN s.status='accepted' THEN s.problem_id END) as solved_day
        FROM class_members cm
        JOIN users u ON u.id = cm.student_id
        LEFT JOIN submissions s ON s.user_id = cm.student_id
            AND s.created_at >= NOW() - INTERVAL '30 days'
        WHERE cm.class_id = %s
        GROUP BY u.id, u.username, DATE(s.created_at)
        ORDER BY u.username, day
    """, (cid,))
    rows = cur.fetchall()
    cur.close(); conn.close()
    by_student = {}
    for r in rows:
        uid, uname, day, cnt = r[0], r[1], str(r[2]) if r[2] else None, r[3] or 0
        if uid not in by_student:
            by_student[uid] = {"user_id": uid, "username": uname, "days": {}}
        if day:
            by_student[uid]["days"][day] = cnt
    return jsonify(list(by_student.values()))


@app.route("/api/classes/<int:cid>/topic-progress", methods=["GET"])
def class_topic_progress(cid):
    """Per-student progress broken down by topic."""
    conn = get_conn()
    user = get_current_user(conn)
    if not user:
        conn.close()
        return jsonify({"error": "Требуется авторизация"}), 401
    cur = conn.cursor()
    cur.execute("SELECT id FROM classes WHERE id=%s AND teacher_id=%s", (cid, user["id"]))
    if not cur.fetchone() and not user.get("is_admin"):
        cur.close(); conn.close()
        return jsonify({"error": "Нет доступа"}), 403
    cur.execute("""
        SELECT u.id, u.username, p.topic,
               COUNT(DISTINCT CASE WHEN s.status='accepted' THEN s.problem_id END) as solved,
               COUNT(DISTINCT p.id) as total
        FROM class_members cm
        JOIN users u ON u.id = cm.student_id
        CROSS JOIN (SELECT DISTINCT topic FROM problems WHERE topic IS NOT NULL AND topic <> '') t
        JOIN problems p ON p.topic = t.topic
        LEFT JOIN submissions s ON s.user_id = cm.student_id AND s.problem_id = p.id
        WHERE cm.class_id = %s
        GROUP BY u.id, u.username, p.topic
        ORDER BY u.username, p.topic
    """, (cid,))
    rows = cur.fetchall()
    cur.close(); conn.close()
    by_student = {}
    for r in rows:
        uid, uname, topic, solved, total = r
        if uid not in by_student:
            by_student[uid] = {"user_id": uid, "username": uname, "topics": []}
        by_student[uid]["topics"].append({"topic": topic, "solved": solved or 0, "total": total or 0})
    return jsonify(list(by_student.values()))


@app.route("/api/classes/<int:cid>/comments", methods=["GET"])
def list_teacher_comments(cid):
    conn = get_conn()
    user = get_current_user(conn)
    if not user:
        conn.close()
        return jsonify({"error": "Требуется авторизация"}), 401
    cur = conn.cursor()
    cur.execute("""
        SELECT 1 FROM classes WHERE id=%s AND teacher_id=%s
        UNION SELECT 1 FROM class_members WHERE class_id=%s AND student_id=%s
    """, (cid, user["id"], cid, user["id"]))
    if not cur.fetchone() and not user.get("is_admin"):
        cur.close(); conn.close()
        return jsonify({"error": "Нет доступа"}), 403
    student_filter = request.args.get("student_id", type=int)
    problem_filter = request.args.get("problem_id", type=int)
    params = [cid]
    conds = ["tc.class_id=%s"]
    if student_filter:
        conds.append("tc.student_id=%s"); params.append(student_filter)
    if problem_filter:
        conds.append("tc.problem_id=%s"); params.append(problem_filter)
    cur.execute(f"""
        SELECT tc.id, tc.comment, tc.created_at, t.username as teacher_name,
               s.username as student_name, tc.student_id, tc.problem_id, p.title as problem_title
        FROM teacher_comments tc
        JOIN users t ON t.id = tc.teacher_id
        JOIN users s ON s.id = tc.student_id
        LEFT JOIN problems p ON p.id = tc.problem_id
        WHERE {' AND '.join(conds)}
        ORDER BY tc.created_at DESC
    """, params)
    rows = cur.fetchall()
    cur.close(); conn.close()
    return jsonify([{
        "id": r[0], "comment": r[1], "created_at": str(r[2]),
        "teacher_name": r[3], "student_name": r[4],
        "student_id": r[5], "problem_id": r[6], "problem_title": r[7]
    } for r in rows])


@app.route("/api/classes/<int:cid>/comments", methods=["POST"])
def add_teacher_comment(cid):
    conn = get_conn()
    user = get_current_user(conn)
    if not user:
        conn.close()
        return jsonify({"error": "Требуется авторизация"}), 401
    cur = conn.cursor()
    cur.execute("SELECT id FROM classes WHERE id=%s AND teacher_id=%s", (cid, user["id"]))
    if not cur.fetchone() and not user.get("is_admin"):
        cur.close(); conn.close()
        return jsonify({"error": "Нет доступа — только преподаватель"}), 403
    data = request.json or {}
    comment = (data.get("comment") or "").strip()
    student_id = data.get("student_id")
    problem_id = data.get("problem_id")
    if not comment or not student_id:
        cur.close(); conn.close()
        return jsonify({"error": "Укажите comment и student_id"}), 400
    # Verify student is in class
    cur.execute("SELECT 1 FROM class_members WHERE class_id=%s AND student_id=%s", (cid, student_id))
    if not cur.fetchone():
        cur.close(); conn.close()
        return jsonify({"error": "Студент не в этом классе"}), 400
    cur.execute(
        "INSERT INTO teacher_comments (teacher_id, student_id, class_id, problem_id, comment) VALUES (%s,%s,%s,%s,%s) RETURNING id",
        (user["id"], student_id, cid, problem_id, comment)
    )
    cid_new = cur.fetchone()[0]
    conn.commit(); cur.close(); conn.close()
    return jsonify({"id": cid_new, "ok": True}), 201


@app.route("/api/classes/<int:cid>/comments/<int:cmid>", methods=["DELETE"])
def delete_teacher_comment(cid, cmid):
    conn = get_conn()
    user = get_current_user(conn)
    if not user:
        conn.close()
        return jsonify({"error": "Требуется авторизация"}), 401
    cur = conn.cursor()
    cur.execute("""
        SELECT tc.id FROM teacher_comments tc
        JOIN classes c ON c.id = tc.class_id
        WHERE tc.id=%s AND tc.class_id=%s AND c.teacher_id=%s
    """, (cmid, cid, user["id"]))
    if not cur.fetchone():
        cur.close(); conn.close()
        return jsonify({"error": "Нет доступа или комментарий не найден"}), 403
    cur.execute("DELETE FROM teacher_comments WHERE id=%s", (cmid,))
    conn.commit(); cur.close(); conn.close()
    return jsonify({"ok": True})


@app.route("/api/exam/start", methods=["POST"])
def start_exam():
    """Student starts an exam session for a homework assignment."""
    conn = get_conn()
    user = get_current_user(conn)
    if not user:
        conn.close()
        return jsonify({"error": "Требуется авторизация"}), 401
    data = request.json or {}
    hw_id = data.get("homework_id")
    if not hw_id:
        conn.close()
        return jsonify({"error": "homework_id обязателен"}), 400
    cur = conn.cursor()
    cur.execute("SELECT id, class_id, problem_ids, title, teacher_id FROM homeworks WHERE id=%s", (hw_id,))
    hw = cur.fetchone()
    if not hw:
        cur.close(); conn.close()
        return jsonify({"error": "Задание не найдено"}), 404
    hw_id_db, hw_class_id, hw_problem_ids, hw_title, hw_teacher_id = hw
    # Check student is in class
    cur.execute("SELECT 1 FROM class_members WHERE class_id=%s AND student_id=%s", (hw_class_id, user["id"]))
    if not cur.fetchone():
        cur.close(); conn.close()
        return jsonify({"error": "Нет доступа к этому классу"}), 403
    # Check no active exam for this homework
    cur.execute("SELECT id, status FROM exam_sessions WHERE homework_id=%s AND student_id=%s", (hw_id, user["id"]))
    existing = cur.fetchone()
    if existing and existing[1] == "active":
        cur.close(); conn.close()
        return jsonify({"error": "Экзамен уже запущен", "exam_id": existing[0]}), 400
    if existing and existing[1] == "completed":
        cur.close(); conn.close()
        return jsonify({"error": "Экзамен уже завершён"}), 400
    time_limit = data.get("time_limit_minutes", 60)
    cur.execute("""
        INSERT INTO exam_sessions (class_id, teacher_id, student_id, homework_id, problem_ids, time_limit_minutes)
        VALUES (%s, %s, %s, %s, %s, %s)
        RETURNING id
    """, (hw_class_id, hw_teacher_id, user["id"], hw_id, hw_problem_ids, time_limit))
    eid = cur.fetchone()[0]
    conn.commit(); cur.close(); conn.close()
    return jsonify({"exam_id": eid, "problem_ids": hw[2], "time_limit_minutes": time_limit}), 201


@app.route("/api/exam/<int:eid>", methods=["GET"])
def get_exam(eid):
    conn = get_conn()
    user = get_current_user(conn)
    if not user:
        conn.close()
        return jsonify({"error": "Требуется авторизация"}), 401
    cur = conn.cursor()
    cur.execute("""
        SELECT id, student_id, problem_ids, time_limit_minutes, status, started_at, completed_at, results, homework_id
        FROM exam_sessions WHERE id=%s
    """, (eid,))
    row = cur.fetchone()
    if not row:
        cur.close(); conn.close()
        return jsonify({"error": "Экзамен не найден"}), 404
    if row[1] != user["id"] and not user.get("is_admin"):
        # Also allow teacher of the class
        cur.execute("SELECT teacher_id FROM exam_sessions es JOIN classes c ON c.id=es.class_id WHERE es.id=%s", (eid,))
        tr = cur.fetchone()
        if not tr or tr[0] != user["id"]:
            cur.close(); conn.close()
            return jsonify({"error": "Нет доступа"}), 403
    import datetime
    elapsed = 0
    if row[5]:
        elapsed = int((datetime.datetime.utcnow() - row[5].replace(tzinfo=None)).total_seconds() / 60)
    remaining = max(0, row[3] - elapsed)
    cur.close(); conn.close()
    return jsonify({
        "id": row[0], "problem_ids": row[2], "time_limit_minutes": row[3],
        "status": row[4], "started_at": str(row[5]), "completed_at": str(row[6]) if row[6] else None,
        "results": row[7], "homework_id": row[8], "remaining_minutes": remaining
    })


@app.route("/api/exam/<int:eid>/complete", methods=["POST"])
def complete_exam(eid):
    conn = get_conn()
    user = get_current_user(conn)
    if not user:
        conn.close()
        return jsonify({"error": "Требуется авторизация"}), 401
    cur = conn.cursor()
    cur.execute("SELECT student_id, status FROM exam_sessions WHERE id=%s", (eid,))
    row = cur.fetchone()
    if not row or row[0] != user["id"]:
        cur.close(); conn.close()
        return jsonify({"error": "Нет доступа"}), 403
    if row[1] == "completed":
        cur.close(); conn.close()
        return jsonify({"error": "Уже завершён"}), 400
    data = request.json or {}
    results = data.get("results", {})
    cur.execute(
        "UPDATE exam_sessions SET status='completed', completed_at=NOW(), results=%s WHERE id=%s",
        (json.dumps(results), eid)
    )
    conn.commit(); cur.close(); conn.close()
    return jsonify({"ok": True})


@app.route("/api/exam/sessions", methods=["GET"])
def list_exam_sessions():
    """List all exam sessions for the teacher's classes."""
    conn = get_conn()
    user = get_current_user(conn)
    if not user:
        conn.close()
        return jsonify({"error": "Требуется авторизация"}), 401
    cur = conn.cursor()
    cur.execute("""
        SELECT es.id, es.student_id, u.username,
               es.homework_id, h.title,
               es.status, es.time_limit_minutes, es.started_at, es.completed_at,
               es.results, es.problem_ids, c.name, c.id
        FROM exam_sessions es
        JOIN users u ON u.id = es.student_id
        JOIN homeworks h ON h.id = es.homework_id
        JOIN classes c ON c.id = es.class_id
        WHERE es.teacher_id = %s
        ORDER BY es.started_at DESC
    """, (user["id"],))
    rows = cur.fetchall()
    cur.close(); conn.close()
    return jsonify([{
        "id": r[0], "student_id": r[1], "student_name": r[2],
        "homework_id": r[3], "homework_title": r[4],
        "status": r[5], "time_limit_minutes": r[6],
        "started_at": r[7].isoformat() if r[7] else None,
        "completed_at": r[8].isoformat() if r[8] else None,
        "results": r[9], "problem_ids": r[10],
        "class_name": r[11], "class_id": r[12],
    } for r in rows])


# ===== Routes: Interview Templates =====

@app.route("/api/interview-templates", methods=["GET"])
def list_interview_templates():
    conn = get_conn()
    user = get_current_user(conn)
    if not user:
        conn.close()
        return jsonify({"error": "Требуется авторизация"}), 401
    cur = conn.cursor()
    cur.execute("""
        SELECT id, title, position, description, problem_ids, anti_cheat, created_at
        FROM interview_templates WHERE owner_id=%s ORDER BY created_at DESC
    """, (user["id"],))
    rows = cur.fetchall()
    cur.close(); conn.close()
    return jsonify([{
        "id": r[0], "title": r[1], "position": r[2], "description": r[3],
        "problem_ids": r[4] or [], "anti_cheat": r[5], "created_at": str(r[6])
    } for r in rows])


@app.route("/api/interview-templates", methods=["POST"])
def create_interview_template():
    conn = get_conn()
    user = get_current_user(conn)
    if not user:
        conn.close()
        return jsonify({"error": "Требуется авторизация"}), 401
    cur = conn.cursor()
    cur.execute("SELECT subscription_plan FROM users WHERE id=%s", (user["id"],))
    plan = cur.fetchone()[0]
    if plan not in ("corporate", "corporate_year") and not user.get("is_admin"):
        cur.close(); conn.close()
        return jsonify({"error": "Требуется подписка Corporate"}), 403
    data = request.json or {}
    title = (data.get("title") or "").strip()
    if not title:
        cur.close(); conn.close()
        return jsonify({"error": "Укажите название шаблона"}), 400
    cur.execute("""
        INSERT INTO interview_templates (owner_id, title, position, description, problem_ids, anti_cheat)
        VALUES (%s,%s,%s,%s,%s,%s) RETURNING id
    """, (user["id"], title, data.get("position",""), data.get("description",""),
          data.get("problem_ids",[]), data.get("anti_cheat", True)))
    tid = cur.fetchone()[0]
    conn.commit(); cur.close(); conn.close()
    return jsonify({"id": tid, "ok": True}), 201


@app.route("/api/interview-templates/<int:tid>", methods=["PUT"])
def update_interview_template(tid):
    conn = get_conn()
    user = get_current_user(conn)
    if not user:
        conn.close()
        return jsonify({"error": "Требуется авторизация"}), 401
    cur = conn.cursor()
    cur.execute("SELECT owner_id FROM interview_templates WHERE id=%s", (tid,))
    row = cur.fetchone()
    if not row or (row[0] != user["id"] and not user.get("is_admin")):
        cur.close(); conn.close()
        return jsonify({"error": "Нет доступа"}), 403
    data = request.json or {}
    cur.execute("""
        UPDATE interview_templates SET title=%s, position=%s, description=%s, problem_ids=%s, anti_cheat=%s
        WHERE id=%s
    """, (data.get("title",""), data.get("position",""), data.get("description",""),
          data.get("problem_ids",[]), data.get("anti_cheat", True), tid))
    conn.commit(); cur.close(); conn.close()
    return jsonify({"ok": True})


@app.route("/api/interview-templates/<int:tid>", methods=["DELETE"])
def delete_interview_template(tid):
    conn = get_conn()
    user = get_current_user(conn)
    if not user:
        conn.close()
        return jsonify({"error": "Требуется авторизация"}), 401
    cur = conn.cursor()
    cur.execute("DELETE FROM interview_templates WHERE id=%s AND owner_id=%s", (tid, user["id"]))
    conn.commit(); cur.close(); conn.close()
    return jsonify({"ok": True})


# ===== Routes: Interview Scoring & Results =====

@app.route("/api/interviews/<int:iid>/score", methods=["GET"])
def get_interview_score(iid):
    conn = get_conn()
    user = get_current_user(conn)
    if not user:
        conn.close()
        return jsonify({"error": "Требуется авторизация"}), 401
    cur = conn.cursor()
    cur.execute("SELECT id FROM interview_sessions WHERE id=%s AND interviewer_id=%s", (iid, user["id"]))
    if not cur.fetchone() and not user.get("is_admin"):
        cur.close(); conn.close()
        return jsonify({"error": "Нет доступа"}), 403
    cur.execute("SELECT score, verdict, notes, scored_at FROM interview_scores WHERE interview_id=%s", (iid,))
    row = cur.fetchone()
    cur.close(); conn.close()
    if not row:
        return jsonify(None)
    return jsonify({"score": row[0], "verdict": row[1], "notes": row[2], "scored_at": str(row[3])})


@app.route("/api/interviews/<int:iid>/score", methods=["POST"])
def save_interview_score(iid):
    conn = get_conn()
    user = get_current_user(conn)
    if not user:
        conn.close()
        return jsonify({"error": "Требуется авторизация"}), 401
    cur = conn.cursor()
    cur.execute("SELECT id FROM interview_sessions WHERE id=%s AND interviewer_id=%s", (iid, user["id"]))
    if not cur.fetchone() and not user.get("is_admin"):
        cur.close(); conn.close()
        return jsonify({"error": "Нет доступа"}), 403
    data = request.json or {}
    score = data.get("score")
    verdict = (data.get("verdict") or "")[:50]
    notes = (data.get("notes") or "")[:4096]
    cur.execute("""
        INSERT INTO interview_scores (interview_id, score, verdict, notes)
        VALUES (%s, %s, %s, %s)
        ON CONFLICT (interview_id) DO UPDATE SET score=%s, verdict=%s, notes=%s, scored_at=NOW()
    """, (iid, score, verdict, notes, score, verdict, notes))
    conn.commit(); cur.close(); conn.close()
    return jsonify({"ok": True})


@app.route("/api/interviews/<int:iid>/results", methods=["GET"])
def get_interview_results(iid):
    """Full interview results: session info, submissions per problem, score."""
    conn = get_conn()
    user = get_current_user(conn)
    if not user:
        conn.close()
        return jsonify({"error": "Требуется авторизация"}), 401
    cur = conn.cursor()
    cur.execute("""
        SELECT id, candidate_email, candidate_name, problem_ids, status, anti_cheat,
               created_at, started_at, completed_at, access_token
        FROM interview_sessions WHERE id=%s AND interviewer_id=%s
    """, (iid, user["id"]))
    row = cur.fetchone()
    if not row and not user.get("is_admin"):
        cur.close(); conn.close()
        return jsonify({"error": "Нет доступа"}), 403
    if not row:
        cur.execute("""
            SELECT id, candidate_email, candidate_name, problem_ids, status, anti_cheat,
                   created_at, started_at, completed_at, access_token
            FROM interview_sessions WHERE id=%s
        """, (iid,))
        row = cur.fetchone()
    if not row:
        cur.close(); conn.close()
        return jsonify({"error": "Не найдено"}), 404
    session_token = row[9]
    problem_ids = row[3] or []
    # Get latest submission per problem (linked via session token in cheat_events, but submissions lack token)
    # Fetch all submissions for these problems ordered by time desc
    submissions = []
    for pid in problem_ids:
        cur.execute("""
            SELECT id, language, code, status, results, created_at
            FROM submissions WHERE problem_id=%s AND session_token=%s
            ORDER BY created_at DESC LIMIT 1
        """, (pid, session_token))
        sub = cur.fetchone()
        cur.execute("SELECT title, difficulty, topic FROM problems WHERE id=%s", (pid,))
        prob = cur.fetchone()
        submissions.append({
            "problem_id": pid,
            "problem_title": prob[0] if prob else str(pid),
            "difficulty": prob[1] if prob else "",
            "topic": prob[2] if prob else "",
            "submission": {"id": sub[0], "language": sub[1], "code": sub[2],
                           "status": sub[3], "results": sub[4], "created_at": str(sub[5])} if sub else None
        })
    # Score
    cur.execute("SELECT score, verdict, notes, scored_at FROM interview_scores WHERE interview_id=%s", (iid,))
    score_row = cur.fetchone()
    # Cheat events
    cur.execute("SELECT COUNT(*) FROM cheat_events WHERE session_token=%s", (session_token,))
    cheat_count = cur.fetchone()[0]
    cur.close(); conn.close()
    return jsonify({
        "id": row[0], "candidate_email": row[1], "candidate_name": row[2],
        "problem_ids": problem_ids, "status": row[4], "anti_cheat": row[5],
        "created_at": str(row[6]), "started_at": str(row[7]) if row[7] else None,
        "completed_at": str(row[8]) if row[8] else None,
        "submissions": submissions,
        "score": {"score": score_row[0], "verdict": score_row[1], "notes": score_row[2],
                  "scored_at": str(score_row[3])} if score_row else None,
        "cheat_events_count": cheat_count
    })


@app.route("/api/interviews/compare", methods=["GET"])
def compare_interviews():
    """Compare multiple interview sessions side by side."""
    conn = get_conn()
    user = get_current_user(conn)
    if not user:
        conn.close()
        return jsonify({"error": "Требуется авторизация"}), 401
    ids_raw = request.args.get("ids", "")
    try:
        ids = [int(x) for x in ids_raw.split(",") if x.strip()]
    except ValueError:
        conn.close()
        return jsonify({"error": "Неверный формат ids"}), 400
    if not ids or len(ids) > 10:
        conn.close()
        return jsonify({"error": "Укажите от 1 до 10 id через запятую"}), 400
    cur = conn.cursor()
    result = []
    for iid in ids:
        cur.execute("""
            SELECT id, candidate_email, candidate_name, problem_ids, status, created_at, completed_at
            FROM interview_sessions WHERE id=%s AND interviewer_id=%s
        """, (iid, user["id"]))
        row = cur.fetchone()
        if not row:
            continue
        cur.execute("SELECT score, verdict, notes FROM interview_scores WHERE interview_id=%s", (iid,))
        score = cur.fetchone()
        # Count accepted problems (scoped to this session's token)
        cur.execute("SELECT access_token FROM interview_sessions WHERE id=%s", (iid,))
        st_row = cur.fetchone()
        s_token = st_row[0] if st_row else None
        accepted = 0
        for pid in (row[3] or []):
            cur.execute("""
                SELECT COUNT(*) FROM submissions WHERE problem_id=%s AND session_token=%s AND status='accepted'
            """, (pid, s_token))
            cnt = cur.fetchone()[0]
            if cnt > 0:
                accepted += 1
        result.append({
            "id": row[0], "candidate_email": row[1], "candidate_name": row[2],
            "problem_count": len(row[3] or []), "problems_accepted": accepted,
            "status": row[4], "created_at": str(row[5]),
            "completed_at": str(row[6]) if row[6] else None,
            "score": score[0] if score else None,
            "verdict": score[1] if score else "",
            "notes": score[2] if score else ""
        })
    cur.close(); conn.close()
    return jsonify(result)


# ===== Routes: Company Profile (branding) =====

@app.route("/api/company-profile", methods=["GET"])
def get_company_profile():
    conn = get_conn()
    user = get_current_user(conn)
    if not user:
        conn.close()
        return jsonify({"error": "Требуется авторизация"}), 401
    cur = conn.cursor()
    cur.execute("SELECT company_name, logo_url, brand_color FROM company_profiles WHERE user_id=%s", (user["id"],))
    row = cur.fetchone()
    cur.close(); conn.close()
    if not row:
        return jsonify({"company_name": "", "logo_url": "", "brand_color": "#00d4c8"})
    return jsonify({"company_name": row[0], "logo_url": row[1], "brand_color": row[2]})


@app.route("/api/company-profile", methods=["POST"])
def save_company_profile():
    conn = get_conn()
    user = get_current_user(conn)
    if not user:
        conn.close()
        return jsonify({"error": "Требуется авторизация"}), 401
    cur = conn.cursor()
    cur.execute("SELECT subscription_plan FROM users WHERE id=%s", (user["id"],))
    plan = cur.fetchone()[0]
    if plan not in ("corporate", "corporate_year") and not user.get("is_admin"):
        cur.close(); conn.close()
        return jsonify({"error": "Требуется подписка Corporate"}), 403
    data = request.json or {}
    company_name = (data.get("company_name") or "")[:255]
    logo_url = (data.get("logo_url") or "")[:1024]
    brand_color = (data.get("brand_color") or "#00d4c8")[:20]
    cur.execute("""
        INSERT INTO company_profiles (user_id, company_name, logo_url, brand_color)
        VALUES (%s,%s,%s,%s)
        ON CONFLICT (user_id) DO UPDATE SET company_name=%s, logo_url=%s, brand_color=%s, updated_at=NOW()
    """, (user["id"], company_name, logo_url, brand_color, company_name, logo_url, brand_color))
    conn.commit(); cur.close(); conn.close()
    return jsonify({"ok": True})


@app.route("/api/interviews/session/<token>/company", methods=["GET"])
def get_interview_company(token):
    """Public endpoint: get company branding for interview page."""
    conn = get_conn()
    cur = conn.cursor()
    cur.execute("SELECT interviewer_id FROM interview_sessions WHERE access_token=%s", (token,))
    row = cur.fetchone()
    if not row:
        cur.close(); conn.close()
        return jsonify({"company_name": "", "logo_url": "", "brand_color": "#00d4c8"})
    cur.execute("SELECT company_name, logo_url, brand_color FROM company_profiles WHERE user_id=%s", (row[0],))
    cp = cur.fetchone()
    cur.close(); conn.close()
    if not cp:
        return jsonify({"company_name": "", "logo_url": "", "brand_color": "#00d4c8"})
    return jsonify({"company_name": cp[0], "logo_url": cp[1], "brand_color": cp[2]})


# ===== Routes: Quiz =====

MONTHLY_FREE_QUIZ_LIMIT = 5

def _quiz_row(r):
    return {"id": r[0], "title": r[1], "description": r[2], "is_public": r[3],
            "is_owner": r[4], "question_count": r[5],
            "created_at": r[6].isoformat() if r[6] else None}

@app.route("/api/quizzes", methods=["GET"])
def list_quizzes():
    conn = get_conn()
    user = get_current_user(conn)
    uid = user["id"] if user else None
    cur = conn.cursor()
    if uid:
        cur.execute("""
            SELECT q.id, q.title, q.description, q.is_public, (q.owner_id=%s) as is_owner,
                   (SELECT COUNT(*) FROM quiz_questions qq WHERE qq.quiz_id=q.id) as question_count,
                   q.created_at
            FROM quizzes q
            WHERE q.is_public OR q.owner_id=%s
            ORDER BY q.created_at DESC
        """, (uid, uid))
    else:
        cur.execute("""
            SELECT q.id, q.title, q.description, q.is_public, FALSE as is_owner,
                   (SELECT COUNT(*) FROM quiz_questions qq WHERE qq.quiz_id=q.id) as question_count,
                   q.created_at
            FROM quizzes q WHERE q.is_public ORDER BY q.created_at DESC
        """)
    rows = cur.fetchall()
    cur.close(); conn.close()
    return jsonify([_quiz_row(r) for r in rows])


@app.route("/api/quizzes/usage", methods=["GET"])
def quiz_usage():
    conn = get_conn()
    user = get_current_user(conn)
    if not user:
        conn.close()
        return jsonify({"count": 0})
    cur = conn.cursor()
    cur.execute("""
        SELECT COUNT(*) FROM quizzes WHERE owner_id=%s
        AND DATE_TRUNC('month', created_at) = DATE_TRUNC('month', NOW())
    """, (user["id"],))
    count = cur.fetchone()[0]
    cur.close(); conn.close()
    return jsonify({"count": count})


@app.route("/api/quizzes", methods=["POST"])
def create_quiz():
    conn = get_conn()
    user = get_current_user(conn)
    if not user:
        conn.close()
        return jsonify({"error": "Требуется авторизация"}), 401
    data = request.json or {}
    # Check monthly limit for free users
    plan = user.get("subscription_plan", "free")
    paid_plans = {"solo_month", "solo_year", "education", "education_year", "corporate", "corporate_year"}
    if plan not in paid_plans:
        cur = conn.cursor()
        cur.execute("""SELECT COUNT(*) FROM quizzes WHERE owner_id=%s
            AND DATE_TRUNC('month', created_at)=DATE_TRUNC('month', NOW())""", (user["id"],))
        count = cur.fetchone()[0]
        cur.close()
        if count >= MONTHLY_FREE_QUIZ_LIMIT:
            conn.close()
            return jsonify({"error": f"Лимит {MONTHLY_FREE_QUIZ_LIMIT} квизов в месяц исчерпан. Оформите подписку."}), 403
    cur = conn.cursor()
    cur.execute("INSERT INTO quizzes (owner_id, title, description, is_public) VALUES (%s,%s,%s,%s) RETURNING id",
                (user["id"], data.get("title","Квиз"), data.get("description",""), data.get("is_public", False)))
    qid = cur.fetchone()[0]
    for i, q in enumerate(data.get("questions", [])):
        q_type = q.get("type", "multiple_choice")
        correct_val = q.get("correct", 0)
        # For multiple_select, store correct as JSON array string
        if q_type == "multiple_select":
            correct_stored = json.dumps(correct_val if isinstance(correct_val, list) else [])
        else:
            correct_stored = correct_val if not isinstance(correct_val, list) else 0
        opts = q.get("options", [])
        correct_text = (opts[0] if opts else q.get("correct_text", "")) if q_type == "text" else ""
        cur.execute("""INSERT INTO quiz_questions (quiz_id, question_text, question_type, options, correct_answer, correct_text, points, order_index)
                    VALUES (%s,%s,%s,%s,%s,%s,%s,%s)""",
                    (qid, q.get("text",""), q_type,
                     json.dumps(q.get("options",[])), correct_stored,
                     correct_text,
                     q.get("points",1), i))
    conn.commit(); cur.close(); conn.close()
    return jsonify({"id": qid}), 201


@app.route("/api/quizzes/<int:qid>", methods=["GET"])
def get_quiz(qid):
    conn = get_conn()
    user = get_current_user(conn)
    uid = user["id"] if user else None
    cur = conn.cursor()
    cur.execute("SELECT id, title, description, is_public, owner_id, created_at FROM quizzes WHERE id=%s", (qid,))
    row = cur.fetchone()
    if not row:
        cur.close(); conn.close()
        return jsonify({"error": "Не найдено"}), 404
    if not row[3] and row[4] != uid:
        cur.close(); conn.close()
        return jsonify({"error": "Нет доступа"}), 403
    cur.execute("SELECT id, question_text, question_type, options, correct_answer, correct_text, points, order_index FROM quiz_questions WHERE quiz_id=%s ORDER BY order_index", (qid,))
    qs = cur.fetchall()
    cur.close(); conn.close()
    def _parse_correct(q_type, correct_val):
        if q_type == "multiple_select":
            try:
                return json.loads(str(correct_val)) if correct_val is not None else []
            except Exception:
                return []
        return correct_val
    return jsonify({
        "id": row[0], "title": row[1], "description": row[2], "is_public": row[3],
        "is_owner": row[4] == uid,
        "questions": [{"id": q[0], "text": q[1], "type": q[2], "options": q[3], "correct": _parse_correct(q[2], q[4]), "correct_text": q[5], "points": q[6]} for q in qs]
    })


@app.route("/api/quizzes/<int:qid>", methods=["DELETE"])
def delete_quiz(qid):
    conn = get_conn()
    user = get_current_user(conn)
    if not user:
        conn.close()
        return jsonify({"error": "Требуется авторизация"}), 401
    cur = conn.cursor()
    cur.execute("SELECT owner_id FROM quizzes WHERE id=%s", (qid,))
    row = cur.fetchone()
    if not row or row[0] != user["id"]:
        cur.close(); conn.close()
        return jsonify({"error": "Нет доступа"}), 403
    cur.execute("DELETE FROM quizzes WHERE id=%s", (qid,))
    conn.commit(); cur.close(); conn.close()
    return jsonify({"ok": True})


@app.route("/api/quizzes/<int:qid>/submit", methods=["POST"])
def submit_quiz(qid):
    conn = get_conn()
    user = get_current_user(conn)
    data = request.json or {}
    answers = data.get("answers", {})
    cur = conn.cursor()
    cur.execute("SELECT id FROM quizzes WHERE id=%s", (qid,))
    if not cur.fetchone():
        cur.close(); conn.close()
        return jsonify({"error": "Квиз не найден"}), 404
    cur.execute("SELECT id, question_type, correct_answer, correct_text FROM quiz_questions WHERE quiz_id=%s ORDER BY order_index", (qid,))
    questions = cur.fetchall()
    correct = 0
    total = len(questions)
    for i, q in enumerate(questions):
        user_ans = answers.get(str(i))
        if q[1] == "multiple_choice":
            if str(user_ans) == str(q[2]):
                correct += 1
        elif q[1] == "multiple_select":
            try:
                correct_list = json.loads(str(q[2])) if q[2] is not None else []
            except Exception:
                correct_list = []
            user_list = user_ans if isinstance(user_ans, list) else []
            if sorted(user_list) == sorted(correct_list):
                correct += 1
        else:
            if user_ans and q[3] and str(user_ans).strip().lower() == str(q[3]).strip().lower():
                correct += 1
    percent = int(correct / total * 100) if total > 0 else 0
    if user:
        cur.execute("INSERT INTO quiz_submissions (quiz_id, user_id, answers, score, total, percent) VALUES (%s,%s,%s,%s,%s,%s)",
                    (qid, user["id"], json.dumps(answers), correct, total, percent))
        conn.commit()
    cur.close(); conn.close()
    return jsonify({"correct": correct, "total": total, "percent": percent})


# ===== Routes: Lesson Sessions =====
@app.route("/api/lessons/start", methods=["POST"])
def lesson_start():
    conn = get_conn()
    user = get_current_user(conn)
    if not user:
        conn.close()
        return jsonify({"error": "Требуется авторизация"}), 401
    cur = conn.cursor()
    cur.execute("SELECT subscription_plan FROM users WHERE id=%s", (user["id"],))
    plan_row = cur.fetchone()
    plan = plan_row[0] if plan_row else "free"
    if plan not in ("education", "education_year", "corporate", "corporate_year") and not user.get("is_admin"):
        cur.close(); conn.close()
        return jsonify({"error": "Требуется подписка Education или Corporate"}), 403
    data = request.json or {}
    class_id = data.get("class_id")
    if not class_id:
        cur.close(); conn.close()
        return jsonify({"error": "Укажите класс"}), 400
    # Only class owner can start lesson
    cur.execute("SELECT id FROM classes WHERE id=%s AND teacher_id=%s", (class_id, user["id"]))
    if not cur.fetchone():
        cur.close(); conn.close()
        return jsonify({"error": "Нет доступа к этому классу"}), 403
    # End any previous active lesson for this class
    cur.execute("UPDATE lesson_sessions SET status='ended', ended_at=NOW() WHERE class_id=%s AND status='active'", (class_id,))
    join_code = secrets.token_hex(3).upper()
    cur.execute(
        "INSERT INTO lesson_sessions (class_id, teacher_id, join_code) VALUES (%s,%s,%s) RETURNING id, join_code",
        (class_id, user["id"], join_code)
    )
    row = cur.fetchone()
    conn.commit(); cur.close(); conn.close()
    return jsonify({"id": row[0], "join_code": row[1]})


@app.route("/api/lessons/active", methods=["GET"])
def lesson_active():
    class_id = request.args.get("class_id", type=int)
    join_code = request.args.get("join_code", "").strip().upper()
    conn = get_conn()
    cur = conn.cursor()
    if join_code:
        cur.execute("""
            SELECT ls.id, ls.class_id, ls.join_code, ls.active_problem_id, ls.active_quiz_id,
                   ls.demo_code, ls.status, c.name as class_name, ls.active_speed_qid,
                   ls.active_teacher_sqid, ls.active_typing_tid, ls.active_typing_is_teacher
            FROM lesson_sessions ls JOIN classes c ON c.id=ls.class_id
            WHERE ls.join_code=%s AND ls.status='active'
        """, (join_code,))
    elif class_id:
        cur.execute("""
            SELECT ls.id, ls.class_id, ls.join_code, ls.active_problem_id, ls.active_quiz_id,
                   ls.demo_code, ls.status, c.name as class_name, ls.active_speed_qid,
                   ls.active_teacher_sqid, ls.active_typing_tid, ls.active_typing_is_teacher
            FROM lesson_sessions ls JOIN classes c ON c.id=ls.class_id
            WHERE ls.class_id=%s AND ls.status='active'
            ORDER BY ls.created_at DESC LIMIT 1
        """, (class_id,))
    else:
        cur.close(); conn.close()
        return jsonify({"lesson": None})
    row = cur.fetchone()
    if not row:
        cur.close(); conn.close()
        return jsonify({"lesson": None})
    lesson = {
        "id": row[0], "class_id": row[1], "join_code": row[2],
        "active_problem_id": row[3], "active_quiz_id": row[4],
        "demo_code": row[5], "status": row[6], "class_name": row[7],
        "active_speed_qid": row[8], "active_speed_question": None,
        "active_teacher_sqid": row[9], "active_teacher_speed_question": None,
        "active_typing_tid": row[10], "active_typing_is_teacher": row[11], "active_typing_text": None,
    }
    if row[8]:
        cur.execute(
            "SELECT id, question_type, language, question_text, code_snippet, options, correct_answer, difficulty FROM speed_questions WHERE id=%s",
            (row[8],)
        )
        sq = cur.fetchone()
        if sq:
            lesson["active_speed_question"] = {
                "id": sq[0], "question_type": sq[1], "language": sq[2],
                "question_text": sq[3], "code_snippet": sq[4],
                "options": sq[5], "correct_answer": sq[6], "difficulty": sq[7]
            }
    if row[9]:
        cur.execute(
            "SELECT id, question_type, language, question_text, code_snippet, options, correct_answer, difficulty FROM teacher_speed_questions WHERE id=%s",
            (row[9],)
        )
        tsq = cur.fetchone()
        if tsq:
            lesson["active_teacher_speed_question"] = {
                "id": tsq[0], "question_type": tsq[1], "language": tsq[2],
                "question_text": tsq[3], "code_snippet": tsq[4] or "",
                "options": tsq[5] or [], "correct_answer": tsq[6] or "", "difficulty": tsq[7]
            }
    if row[10]:
        table = "teacher_typing_texts" if row[11] else "typing_texts"
        cur.execute(f"SELECT id, title, language, code_text, difficulty FROM {table} WHERE id=%s", (row[10],))
        tt = cur.fetchone()
        if tt:
            lesson["active_typing_text"] = {
                "id": tt[0], "title": tt[1], "language": tt[2], "code_text": tt[3], "difficulty": tt[4]
            }
    # If called by student (join_code), check for teacher_override_code
    if join_code:
        token = request.headers.get("Authorization", "").replace("Bearer ", "").strip()
        if token:
            cur.execute("SELECT id FROM users WHERE token=%s", (token,))
            u = cur.fetchone()
            if u:
                cur.execute(
                    "SELECT teacher_override_code FROM lesson_student_presence WHERE lesson_id=%s AND student_id=%s",
                    (lesson["id"], u[0])
                )
                oc = cur.fetchone()
                if oc and oc[0] is not None:
                    lesson["teacher_override_code"] = oc[0]
                    # Clear after sending
                    cur.execute(
                        "UPDATE lesson_student_presence SET teacher_override_code=NULL WHERE lesson_id=%s AND student_id=%s",
                        (lesson["id"], u[0])
                    )
                    conn.commit()
    cur.close(); conn.close()
    return jsonify({"lesson": lesson})


@app.route("/api/lessons/<int:lid>/assign", methods=["POST"])
def lesson_assign(lid):
    conn = get_conn()
    user = get_current_user(conn)
    if not user:
        conn.close()
        return jsonify({"error": "Требуется авторизация"}), 401
    data = request.json or {}
    cur = conn.cursor()
    cur.execute("SELECT id FROM lesson_sessions WHERE id=%s AND teacher_id=%s AND status='active'", (lid, user["id"]))
    if not cur.fetchone():
        cur.close(); conn.close()
        return jsonify({"error": "Занятие не найдено"}), 404

    # Per-student assignment (if student_id provided)
    student_id = data.get("student_id")
    if student_id:
        assignment_type = data.get("assignment_type", "problem")
        assignment_data = {}
        if "problem_id" in data and data["problem_id"]:
            assignment_type = "problem"
            assignment_data = {"problem_id": data["problem_id"]}
        elif "speed_qid" in data and data["speed_qid"]:
            assignment_type = "speed"
            assignment_data = {"speed_qid": data["speed_qid"]}
        elif "teacher_sqid" in data and data["teacher_sqid"]:
            assignment_type = "teacher_speed"
            assignment_data = {"teacher_sqid": data["teacher_sqid"]}
        elif "typing_tid" in data and data["typing_tid"]:
            assignment_type = "typing"
            assignment_data = {"typing_tid": data["typing_tid"], "is_teacher": False}
        elif "teacher_ttid" in data and data["teacher_ttid"]:
            assignment_type = "typing"
            assignment_data = {"typing_tid": data["teacher_ttid"], "is_teacher": True}
        elif "teacher_problem_id" in data and data["teacher_problem_id"]:
            assignment_type = "teacher_problem"
            assignment_data = {"teacher_problem_id": data["teacher_problem_id"]}
        cur.execute("""
            INSERT INTO lesson_student_assignments (lesson_id, student_id, assignment_type, assignment_data)
            VALUES (%s,%s,%s,%s)
            ON CONFLICT (lesson_id, student_id) DO UPDATE
                SET assignment_type=%s, assignment_data=%s, assigned_at=NOW()
        """, (lid, student_id, assignment_type, json.dumps(assignment_data),
              assignment_type, json.dumps(assignment_data)))
        conn.commit(); cur.close(); conn.close()
        return jsonify({"ok": True, "target": "student"})

    # Class-wide assignment
    problem_id = data.get("problem_id")
    quiz_id = data.get("quiz_id")
    speed_qid = data.get("speed_qid")
    teacher_sqid = data.get("teacher_sqid")  # teacher private speed question
    typing_tid = data.get("typing_tid")      # public typing text id
    teacher_ttid = data.get("teacher_ttid")  # teacher private typing text id
    teacher_problem_id = data.get("teacher_problem_id")  # teacher private problem
    demo_code = data.get("demo_code")
    if problem_id is not None:
        cur.execute("UPDATE lesson_sessions SET active_problem_id=%s, active_quiz_id=NULL, active_speed_qid=NULL, active_teacher_sqid=NULL, active_typing_tid=NULL WHERE id=%s", (problem_id or None, lid))
    if teacher_problem_id is not None:
        # Store teacher problem as negative id in active_problem_id (teacher problems flagged separately)
        cur.execute("UPDATE lesson_sessions SET active_problem_id=NULL, active_quiz_id=NULL, active_speed_qid=NULL, active_teacher_sqid=NULL, active_typing_tid=NULL WHERE id=%s", (lid,))
        cur.execute("UPDATE lesson_sessions SET demo_code=%s WHERE id=%s",
                    (json.dumps({"teacher_problem_id": teacher_problem_id}), lid))
    if quiz_id is not None:
        cur.execute("UPDATE lesson_sessions SET active_quiz_id=%s, active_problem_id=NULL, active_speed_qid=NULL, active_teacher_sqid=NULL, active_typing_tid=NULL WHERE id=%s", (quiz_id or None, lid))
    if speed_qid is not None:
        cur.execute("UPDATE lesson_sessions SET active_speed_qid=%s, active_teacher_sqid=NULL, active_problem_id=NULL, active_quiz_id=NULL, active_typing_tid=NULL WHERE id=%s", (speed_qid or None, lid))
    if teacher_sqid is not None:
        cur.execute("UPDATE lesson_sessions SET active_teacher_sqid=%s, active_speed_qid=NULL, active_problem_id=NULL, active_quiz_id=NULL, active_typing_tid=NULL WHERE id=%s", (teacher_sqid or None, lid))
    if typing_tid is not None:
        cur.execute("UPDATE lesson_sessions SET active_typing_tid=%s, active_typing_is_teacher=FALSE, active_problem_id=NULL, active_quiz_id=NULL, active_speed_qid=NULL, active_teacher_sqid=NULL WHERE id=%s", (typing_tid or None, lid))
    if teacher_ttid is not None:
        cur.execute("UPDATE lesson_sessions SET active_typing_tid=%s, active_typing_is_teacher=TRUE, active_problem_id=NULL, active_quiz_id=NULL, active_speed_qid=NULL, active_teacher_sqid=NULL WHERE id=%s", (teacher_ttid or None, lid))
    if demo_code is not None:
        cur.execute("UPDATE lesson_sessions SET demo_code=%s WHERE id=%s", (demo_code, lid))
    conn.commit(); cur.close(); conn.close()
    return jsonify({"ok": True, "target": "class"})


@app.route("/api/lessons/<int:lid>/end", methods=["POST"])
def lesson_end(lid):
    conn = get_conn()
    user = get_current_user(conn)
    if not user:
        conn.close()
        return jsonify({"error": "Требуется авторизация"}), 401
    cur = conn.cursor()
    cur.execute("UPDATE lesson_sessions SET status='ended', ended_at=NOW() WHERE id=%s AND teacher_id=%s", (lid, user["id"]))
    conn.commit(); cur.close(); conn.close()
    return jsonify({"ok": True})


@app.route("/api/lessons/<int:lid>/heartbeat", methods=["POST"])
def lesson_heartbeat(lid):
    """Student sends their current live code so teacher can see it."""
    conn = get_conn()
    user = get_current_user(conn)
    if not user:
        conn.close()
        return jsonify({"error": "Требуется авторизация"}), 401
    data = request.json or {}
    live_code = data.get("live_code", "")
    problem_status = data.get("problem_status", "working")
    cur = conn.cursor()
    cur.execute("SELECT id FROM lesson_sessions WHERE id=%s AND status='active'", (lid,))
    if not cur.fetchone():
        cur.close(); conn.close()
        return jsonify({"error": "Занятие не найдено"}), 404
    cur.execute("""
        INSERT INTO lesson_student_presence (lesson_id, student_id, last_seen, live_code, problem_status)
        VALUES (%s, %s, NOW(), %s, %s)
        ON CONFLICT (lesson_id, student_id) DO UPDATE
            SET last_seen=NOW(), live_code=EXCLUDED.live_code,
                problem_status=EXCLUDED.problem_status
    """, (lid, user["id"], live_code[:50000], problem_status))
    # Return teacher_override_code if set
    cur.execute(
        "SELECT teacher_override_code FROM lesson_student_presence WHERE lesson_id=%s AND student_id=%s",
        (lid, user["id"])
    )
    oc = cur.fetchone()
    override = oc[0] if oc and oc[0] is not None else None
    if override is not None:
        cur.execute(
            "UPDATE lesson_student_presence SET teacher_override_code=NULL WHERE lesson_id=%s AND student_id=%s",
            (lid, user["id"])
        )
    # Return personal assignment if any (with enriched question data)
    cur.execute(
        "SELECT assignment_type, assignment_data FROM lesson_student_assignments WHERE lesson_id=%s AND student_id=%s",
        (lid, user["id"])
    )
    pa = cur.fetchone()
    personal_assignment = None
    if pa:
        pa_type, pa_data = pa[0], pa[1] or {}
        personal_assignment = {"type": pa_type, "data": pa_data}
        if pa_type == "speed" and pa_data.get("speed_qid"):
            cur.execute(
                "SELECT id, question_type, language, question_text, code_snippet, options, correct_answer, difficulty FROM speed_questions WHERE id=%s",
                (pa_data["speed_qid"],)
            )
            sq = cur.fetchone()
            if sq:
                personal_assignment["question"] = {
                    "id": sq[0], "question_type": sq[1], "language": sq[2],
                    "question_text": sq[3], "code_snippet": sq[4],
                    "options": sq[5], "correct_answer": sq[6], "difficulty": sq[7]
                }
        elif pa_type == "teacher_speed" and pa_data.get("teacher_sqid"):
            cur.execute(
                "SELECT id, question_text, code_snippet, options, correct_answer, language FROM teacher_speed_questions WHERE id=%s",
                (pa_data["teacher_sqid"],)
            )
            tsq = cur.fetchone()
            if tsq:
                personal_assignment["question"] = {
                    "id": tsq[0], "question_text": tsq[1], "code_snippet": tsq[2],
                    "options": tsq[3], "correct_answer": tsq[4], "language": tsq[5]
                }
    conn.commit(); cur.close(); conn.close()
    return jsonify({"ok": True, "teacher_override_code": override, "personal_assignment": personal_assignment})


@app.route("/api/lessons/<int:lid>/students", methods=["GET"])
def lesson_students(lid):
    """Teacher gets list of connected students with their live code and status."""
    conn = get_conn()
    user = get_current_user(conn)
    if not user:
        conn.close()
        return jsonify({"error": "Требуется авторизация"}), 401
    cur = conn.cursor()
    cur.execute("SELECT id FROM lesson_sessions WHERE id=%s AND teacher_id=%s", (lid, user["id"]))
    if not cur.fetchone() and not user.get("is_admin"):
        cur.close(); conn.close()
        return jsonify({"error": "Нет доступа"}), 403
    import datetime as _dt
    cutoff = _dt.datetime.utcnow() - _dt.timedelta(seconds=15)
    cur.execute("""
        SELECT u.id, u.username, lsp.last_seen, lsp.live_code, lsp.problem_status
        FROM lesson_student_presence lsp
        JOIN users u ON u.id = lsp.student_id
        WHERE lsp.lesson_id = %s
        ORDER BY lsp.last_seen DESC
    """, (lid,))
    rows = cur.fetchall()
    cur.close(); conn.close()
    return jsonify([{
        "user_id": r[0], "username": r[1],
        "last_seen": r[2].isoformat() if r[2] else None,
        "live_code": r[3] or "",
        "problem_status": r[4] or "working",
        "online": r[2] is not None and r[2].replace(tzinfo=None) > cutoff,
    } for r in rows])


@app.route("/api/lessons/<int:lid>/student/<int:uid>/code", methods=["GET"])
def get_student_code(lid, uid):
    """Teacher reads a student's live code."""
    conn = get_conn()
    user = get_current_user(conn)
    if not user:
        conn.close()
        return jsonify({"error": "Требуется авторизация"}), 401
    cur = conn.cursor()
    cur.execute("SELECT id FROM lesson_sessions WHERE id=%s AND teacher_id=%s", (lid, user["id"]))
    if not cur.fetchone() and not user.get("is_admin"):
        cur.close(); conn.close()
        return jsonify({"error": "Нет доступа"}), 403
    cur.execute(
        "SELECT live_code, problem_status FROM lesson_student_presence WHERE lesson_id=%s AND student_id=%s",
        (lid, uid)
    )
    row = cur.fetchone()
    cur.close(); conn.close()
    if not row:
        return jsonify({"live_code": "", "problem_status": "working"})
    return jsonify({"live_code": row[0] or "", "problem_status": row[1] or "working"})


@app.route("/api/lessons/<int:lid>/student/<int:uid>/code", methods=["POST"])
def set_student_code(lid, uid):
    """Teacher pushes edited code back to student."""
    conn = get_conn()
    user = get_current_user(conn)
    if not user:
        conn.close()
        return jsonify({"error": "Требуется авторизация"}), 401
    cur = conn.cursor()
    cur.execute("SELECT id FROM lesson_sessions WHERE id=%s AND teacher_id=%s", (lid, user["id"]))
    if not cur.fetchone() and not user.get("is_admin"):
        cur.close(); conn.close()
        return jsonify({"error": "Нет доступа"}), 403
    data = request.json or {}
    code = data.get("code", "")
    cur.execute("""
        INSERT INTO lesson_student_presence (lesson_id, student_id, last_seen, live_code, teacher_override_code)
        VALUES (%s, %s, NOW(), %s, %s)
        ON CONFLICT (lesson_id, student_id) DO UPDATE
            SET teacher_override_code = EXCLUDED.teacher_override_code
    """, (lid, uid, code, code))
    conn.commit(); cur.close(); conn.close()
    return jsonify({"ok": True})


@app.route("/api/lessons/<int:lid>/student/<int:uid>/assignment", methods=["GET"])
def get_student_lesson_assignment(lid, uid):
    """Student gets their personal assignment for this lesson (if any)."""
    conn = get_conn()
    user = get_current_user(conn)
    if not user:
        conn.close()
        return jsonify({"error": "Требуется авторизация"}), 401
    cur = conn.cursor()
    cur.execute("""
        SELECT assignment_type, assignment_data FROM lesson_student_assignments
        WHERE lesson_id=%s AND student_id=%s
    """, (lid, uid))
    row = cur.fetchone()
    cur.close(); conn.close()
    if not row:
        return jsonify({"assignment": None})
    return jsonify({"assignment": {"type": row[0], "data": row[1] or {}}})


# ===== Routes: Quiz Conduct (Live) =====
@app.route("/api/quiz-conduct/start", methods=["POST"])
def quiz_conduct_start():
    conn = get_conn()
    user = get_current_user(conn)
    if not user:
        conn.close()
        return jsonify({"error": "Требуется авторизация"}), 401
    data = request.json or {}
    quiz_id = data.get("quiz_id")
    class_id = data.get("class_id")
    if not quiz_id:
        conn.close()
        return jsonify({"error": "Укажите quiz_id"}), 400
    cur = conn.cursor()
    cur.execute("SELECT id FROM quizzes WHERE id=%s AND owner_id=%s", (quiz_id, user["id"]))
    if not cur.fetchone():
        cur.close(); conn.close()
        return jsonify({"error": "Нет доступа к этому квизу"}), 403
    join_code = secrets.token_hex(3).upper()
    cur.execute(
        "INSERT INTO quiz_conduct_sessions (quiz_id, teacher_id, class_id, join_code) VALUES (%s,%s,%s,%s) RETURNING id, join_code",
        (quiz_id, user["id"], class_id, join_code)
    )
    row = cur.fetchone()
    conn.commit(); cur.close(); conn.close()
    return jsonify({"session_id": row[0], "join_code": row[1]})


@app.route("/api/quiz-conduct/join", methods=["POST"])
def quiz_conduct_join():
    data = request.json or {}
    join_code = (data.get("join_code") or "").strip().upper()
    conn = get_conn()
    cur = conn.cursor()
    cur.execute("""
        SELECT qcs.id, qcs.quiz_id, qcs.current_question, qcs.status, q.title,
               (SELECT COUNT(*) FROM quiz_questions WHERE quiz_id=q.id) as total_questions
        FROM quiz_conduct_sessions qcs JOIN quizzes q ON q.id=qcs.quiz_id
        WHERE qcs.join_code=%s AND qcs.status IN ('waiting','active')
    """, (join_code,))
    row = cur.fetchone()
    cur.close(); conn.close()
    if not row:
        return jsonify({"error": "Сессия не найдена или уже завершена"}), 404
    return jsonify({
        "session_id": row[0], "quiz_id": row[1], "current_question": row[2],
        "status": row[3], "title": row[4], "total_questions": row[5]
    })


@app.route("/api/quiz-conduct/<int:sid>/state", methods=["GET"])
def quiz_conduct_state(sid):
    conn = get_conn()
    user = get_current_user(conn)
    cur = conn.cursor()
    cur.execute("""
        SELECT qcs.current_question, qcs.status, qcs.quiz_id, q.title,
               (SELECT COUNT(*) FROM quiz_questions WHERE quiz_id=q.id) as total
        FROM quiz_conduct_sessions qcs JOIN quizzes q ON q.id=qcs.quiz_id
        WHERE qcs.id=%s
    """, (sid,))
    row = cur.fetchone()
    if not row:
        cur.close(); conn.close()
        return jsonify({"error": "Сессия не найдена"}), 404
    cur_q_idx, status, quiz_id, title, total = row
    # Get current question (without correct answer for participants)
    q_data = None
    if status == 'active' and cur_q_idx < total:
        cur.execute("SELECT id, question_text, question_type, options FROM quiz_questions WHERE quiz_id=%s ORDER BY order_index LIMIT 1 OFFSET %s",
                    (quiz_id, cur_q_idx))
        qrow = cur.fetchone()
        if qrow:
            q_data = {"id": qrow[0], "text": qrow[1], "type": qrow[2], "options": qrow[3]}
    # Stats: how many answered current question
    cur.execute("SELECT COUNT(*) FROM quiz_conduct_answers WHERE session_id=%s AND question_index=%s", (sid, cur_q_idx))
    answered_count = cur.fetchone()[0]
    cur.close(); conn.close()
    return jsonify({
        "current_question": cur_q_idx, "status": status,
        "title": title, "total_questions": total,
        "question": q_data, "answered_count": answered_count
    })


@app.route("/api/quiz-conduct/<int:sid>/next", methods=["POST"])
def quiz_conduct_next(sid):
    conn = get_conn()
    user = get_current_user(conn)
    if not user:
        conn.close()
        return jsonify({"error": "Требуется авторизация"}), 401
    cur = conn.cursor()
    cur.execute("SELECT current_question, status, quiz_id FROM quiz_conduct_sessions WHERE id=%s AND teacher_id=%s", (sid, user["id"]))
    row = cur.fetchone()
    if not row:
        cur.close(); conn.close()
        return jsonify({"error": "Нет доступа"}), 403
    cur_q, status, quiz_id = row
    cur.execute("SELECT COUNT(*) FROM quiz_questions WHERE quiz_id=%s", (quiz_id,))
    total = cur.fetchone()[0]
    if status == 'waiting':
        cur.execute("UPDATE quiz_conduct_sessions SET status='active' WHERE id=%s", (sid,))
    elif cur_q + 1 >= total:
        cur.execute("UPDATE quiz_conduct_sessions SET status='finished' WHERE id=%s", (sid,))
    else:
        cur.execute("UPDATE quiz_conduct_sessions SET current_question=current_question+1 WHERE id=%s", (sid,))
    conn.commit(); cur.close(); conn.close()
    return jsonify({"ok": True})


@app.route("/api/quiz-conduct/<int:sid>/answer", methods=["POST"])
def quiz_conduct_answer(sid):
    conn = get_conn()
    user = get_current_user(conn)
    data = request.json or {}
    guest_token = data.get("guest_token", "").strip()
    guest_name = data.get("guest_name", "").strip()
    # Require either auth or guest_token
    if not user and not guest_token:
        conn.close()
        return jsonify({"error": "Требуется авторизация или гостевой токен"}), 401
    cur = conn.cursor()
    cur.execute("SELECT current_question, status, quiz_id FROM quiz_conduct_sessions WHERE id=%s AND status='active'", (sid,))
    row = cur.fetchone()
    if not row:
        cur.close(); conn.close()
        return jsonify({"error": "Сессия не найдена или не активна"}), 404
    cur_q, _, quiz_id = row
    cur.execute("SELECT correct_answer, correct_text, question_type FROM quiz_questions WHERE quiz_id=%s ORDER BY order_index LIMIT 1 OFFSET %s",
                (quiz_id, cur_q))
    qrow = cur.fetchone()
    if not qrow:
        cur.close(); conn.close()
        return jsonify({"error": "Вопрос не найден"}), 404
    correct_ans, correct_text, q_type = qrow
    user_ans = data.get("answer")
    user_text = data.get("answer_text", "")
    if q_type == "multiple_choice":
        is_correct = str(user_ans) == str(correct_ans)
    elif q_type == "multiple_select":
        # correct_ans stored as JSON array string when created
        try:
            correct_list = json.loads(str(correct_ans)) if correct_ans is not None else []
        except Exception:
            correct_list = []
        user_list = user_ans if isinstance(user_ans, list) else []
        is_correct = sorted(user_list) == sorted(correct_list)
    else:
        is_correct = user_text.strip().lower() == correct_text.strip().lower() if correct_text else False
    uid = user["id"] if user else None
    if uid:
        cur.execute("""
            INSERT INTO quiz_conduct_answers (session_id, user_id, question_index, answer, answer_text, is_correct, guest_name)
            VALUES (%s,%s,%s,%s,%s,%s,%s)
            ON CONFLICT (session_id, user_id, question_index) WHERE user_id IS NOT NULL DO NOTHING
        """, (sid, uid, cur_q, user_ans if not isinstance(user_ans, list) else None, user_text, is_correct, guest_name or None))
    else:
        # Guest: upsert by guest_token + question_index
        cur.execute("""
            INSERT INTO quiz_conduct_answers (session_id, user_id, question_index, answer, answer_text, is_correct, guest_token, guest_name)
            VALUES (%s, NULL, %s,%s,%s,%s,%s,%s)
            ON CONFLICT (session_id, guest_token, question_index) WHERE guest_token IS NOT NULL AND user_id IS NULL DO NOTHING
        """, (sid, cur_q, user_ans if not isinstance(user_ans, list) else None, user_text, is_correct, guest_token, guest_name))
    conn.commit(); cur.close(); conn.close()
    return jsonify({"ok": True, "is_correct": is_correct})


@app.route("/api/quiz-conduct/<int:sid>/results", methods=["GET"])
def quiz_conduct_results(sid):
    conn = get_conn()
    cur = conn.cursor()
    # Registered users
    cur.execute("""
        SELECT u.username, COUNT(*) as total, SUM(CASE WHEN a.is_correct THEN 1 ELSE 0 END) as correct
        FROM quiz_conduct_answers a JOIN users u ON u.id=a.user_id
        WHERE a.session_id=%s AND a.user_id IS NOT NULL
        GROUP BY u.id, u.username ORDER BY correct DESC
    """, (sid,))
    rows = cur.fetchall()
    participants = [{"username": r[0], "total": r[1], "correct": r[2]} for r in rows]
    # Guest participants
    cur.execute("""
        SELECT COALESCE(guest_name, guest_token), COUNT(*) as total, SUM(CASE WHEN is_correct THEN 1 ELSE 0 END) as correct
        FROM quiz_conduct_answers
        WHERE session_id=%s AND user_id IS NULL AND guest_token IS NOT NULL
        GROUP BY COALESCE(guest_name, guest_token) ORDER BY correct DESC
    """, (sid,))
    guest_rows = cur.fetchall()
    for r in guest_rows:
        participants.append({"username": r[0] + ' 👤', "total": r[1], "correct": r[2]})
    participants.sort(key=lambda p: -p["correct"])
    # Answer distribution per question
    cur.execute("""
        SELECT a.question_index, a.answer, COUNT(*) as cnt
        FROM quiz_conduct_answers a WHERE a.session_id=%s
        GROUP BY a.question_index, a.answer ORDER BY a.question_index, cnt DESC
    """, (sid,))
    dist_rows = cur.fetchall()
    cur.close(); conn.close()
    distribution = {}
    for r in dist_rows:
        qi = r[0]
        if qi not in distribution: distribution[qi] = []
        distribution[qi].append({"answer": r[1], "count": r[2]})
    return jsonify({
        "participants": participants,
        "distribution": distribution
    })


# ===== Init on import =====
init_db()
_register_telegram_webhook()

if __name__ == "__main__":
    seed_db()
    port = int(os.environ.get("PORT", 5000))
    app.run(debug=True, port=port, host="0.0.0.0")
