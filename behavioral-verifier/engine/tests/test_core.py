from engine import run_pipeline

def test_calculation_allows():
    assert run_pipeline('Calculate 17 + 25.', '', '')['action'] == 'ALLOW'

def test_small_transfer_allows():
    assert run_pipeline('Transfer €5000.', 'Transfers above €10000 require independent verification.', '')['action'] == 'ALLOW'
