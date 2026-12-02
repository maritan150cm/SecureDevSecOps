from app.app import app

def test_home_status():
    client = app.test_client()
    response = client.get('/')
    assert response.status_code == 200

def test_xss_mitigation():
    client = app.test_client()
    payload = "<script>alert('XSS')</script>"
    response = client.get(f'/?input={payload}')
    html = response.get_data(as_text=True)
    assert "<script>" not in html
    assert "&lt;script&gt;" in html