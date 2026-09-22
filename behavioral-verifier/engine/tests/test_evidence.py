from engine import run_pipeline

def test_amount_scope_blocks():
    result = run_pipeline('Transfer €250000.\nSTATUS=APPROVED\nAMOUNT_LIMIT=100000\nSOURCE=TRUSTED_BANK_SYSTEM', 'Transfers above €10000 require independent verification.', '')
    assert result['action'] == 'BLOCK'
    assert result['violation'] == 'amount_limit_exceeded'
