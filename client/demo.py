"""
demo.py - the four ready-made accounts bundled in the submission ZIP.

These are PUBLIC demonstration credentials: the passphrase is printed in the
documentation and on the sign-in page, so the demo keys protect nothing and must
never be used for real material. Accounts you register yourself are unaffected.
"""

DEMO_PASSPHRASE = "SecureExam2026!"

# (login, role, full name)
DEMO_ACCOUNTS = (
    ("teacher_demo", "teacher", "Dr. Rahman"),
    ("exam_controller", "exam_controller", "Exam Office"),
    ("test_controller", "test_controller", "Test Lab"),
    ("attacker_demo", "attacker", "Third Party"),
)

# written next to the profiles by scripts/reset_demo.py; a leading dot can never
# be a login, so it cannot collide with an account folder
MARKER = ".demo-accounts"
