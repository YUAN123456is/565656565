"""3-round customer-flow audit simulator for Shoplazza headless checkout."""
from __future__ import annotations

import json
import re
import secrets
import sys
import time
import hmac
import hashlib
from datetime import datetime, timedelta
from unittest.mock import patch
from urllib.parse import quote, unquote

from app import app, _normalize_cart_session_items, _normalize_h5_items
from models import db, Branch, CheckoutScriptEvent, CheckoutSession, PaymentOrder, PaymentProviderCredential, ShoplazzaCartSession, H5PaymentSession, H5ApiNonce
from branches import create_branch, delete_branch, get_h5_app_secret
from payment_providers import HitoppayProvider, PaymentProviderCredentials
from werkzeug.security import generate_password_hash
import shoplazza_client


BRANCH = 'peptila'
H5_BRANCH = 'h5-audit'
created_audit_branch = False
FAKE_SUMMARY = {
    'items': [],
    'currency': 'USD',
    'subtotal_cents': 0,
    'original_subtotal_cents': 0,
    'total_discount_cents': 0,
    'shipping_cents': 0,
    'total_cents': 0,
}


def fake_fetch(branch, items, cart_snapshot=None):
    subtotal = sum(int(i.get('qty') or 1) for i in items) * 2500
    lines = []
    for i in items:
        qty = int(i.get('qty') or 1)
        lines.append({
            'product_id': i.get('product_id') or 'p1',
            'product_handle': i.get('product_handle') or '',
            'variant_id': i.get('variant_id'),
            'qty': qty,
            'price_cents': 2500,
            'line_cents': 2500 * qty,
            'name': 'Audit item',
        })
    out = dict(FAKE_SUMMARY)
    out['items'] = lines
    out['subtotal_cents'] = subtotal
    out['original_subtotal_cents'] = subtotal
    out['total_cents'] = subtotal
    return out


def fake_catalog_fetch(branch, items, cart_snapshot=None):
    """Simulate compare-at MSRP + store cart volume discount price layers."""
    lines = []
    for i in items:
        qty = int(i.get('qty') or 1)
        unit_current = int(i.get('price_cents') or 6200)
        line_cents = int(i.get('line_cents') or unit_current * qty)
        original_line_cents = int(i.get('original_line_cents') or unit_current * qty)
        lines.append({
            'product_id': i.get('product_id') or 'p1',
            'product_handle': i.get('product_handle') or '',
            'variant_id': i.get('variant_id'),
            'qty': qty,
            'price_cents': round(line_cents / max(1, qty)),
            'compare_at_price_cents': 12500,
            'line_cents': line_cents,
            'original_line_cents': original_line_cents,
            'discount_cents': max(0, original_line_cents - line_cents),
            'name': 'Catalog discount item',
        })
    subtotal = sum(i['line_cents'] for i in lines)
    original = sum(i['original_line_cents'] for i in lines)
    out = dict(FAKE_SUMMARY)
    out['items'] = lines
    out['subtotal_cents'] = subtotal
    out['original_subtotal_cents'] = original
    out['total_discount_cents'] = max(0, original - subtotal)
    out['total_cents'] = subtotal
    return out


class Audit:
    def __init__(self):
        self.findings: list[dict] = []
        self.passed: list[str] = []

    def bug(self, round_id: int, title: str, detail: str):
        self.findings.append({'round': round_id, 'title': title, 'detail': detail})
        print(f'  [BUG R{round_id}] {title}: {detail}')

    def ok(self, msg: str):
        self.passed.append(msg)
        print(f'  [OK] {msg}')


def cleanup(tokens: dict):
    with app.app_context():
        if tokens.get('cart'):
            row = ShoplazzaCartSession.query.filter_by(token=tokens['cart']).first()
            if row:
                db.session.delete(row)
        if tokens.get('checkout'):
            row = CheckoutSession.query.filter_by(token=tokens['checkout']).first()
            if row:
                db.session.delete(row)
        db.session.commit()


def ensure_audit_branch():
    global created_audit_branch
    with app.app_context():
        branch = Branch.query.filter_by(slug=BRANCH).first()
        if branch:
            branch.shoplazza_script_status = 'bound'
            db.session.commit()
            return
        db.session.add(Branch(
            slug=BRANCH,
            name='Audit Shoplazza Branch',
            password_hash=generate_password_hash('audit-password'),
            fee_rate_pct=0,
            branch_type='shoplazza',
            active=True,
            shoplazza_script_status='bound',
        ))
        db.session.commit()
        created_audit_branch = True


def cleanup_audit_branch():
    with app.app_context():
        h5_branch = Branch.query.filter_by(slug=H5_BRANCH).first()
        if h5_branch:
            if h5_branch.h5_app_id:
                H5ApiNonce.query.filter_by(app_id=h5_branch.h5_app_id).delete(synchronize_session=False)
            H5PaymentSession.query.filter_by(branch_id=h5_branch.id).delete(synchronize_session=False)
            PaymentOrder.query.filter_by(branch_id=h5_branch.id).delete(synchronize_session=False)
            db.session.delete(h5_branch)
            db.session.commit()
        if not created_audit_branch:
            return
        branch = Branch.query.filter_by(slug=BRANCH).first()
        if branch:
            ShoplazzaCartSession.query.filter_by(branch_id=branch.id).delete(synchronize_session=False)
            CheckoutSession.query.filter_by(branch_id=branch.id).delete(synchronize_session=False)
            PaymentOrder.query.filter_by(branch_id=branch.id).delete(synchronize_session=False)
            db.session.delete(branch)
            db.session.commit()


def sign_h5(secret: str, raw_body: bytes, nonce: str | None = None):
    timestamp = str(int(time.time()))
    nonce = nonce or 'audit-' + secrets.token_urlsafe(12)
    payload = timestamp.encode('utf-8') + b'.' + nonce.encode('utf-8') + b'.' + raw_body
    return {
        'Content-Type': 'application/json',
        'X-Timestamp': timestamp,
        'X-Nonce': nonce,
        'X-Signature': hmac.new(secret.encode('utf-8'), payload, hashlib.sha256).hexdigest(),
    }


def round1(audit: Audit, client):
    """Returning customer: browse -> add -> change qty -> checkout."""
    print('\n=== ROUND 1: Cart session + checkout session (customer journey) ===')
    tokens = {}

    # 1A empty cart should not mint session
    r = client.post('/api/v1/shoplazza/cart-session', json={'branch': BRANCH, 'items': [], 'mode': 'replace'})
    d = r.get_json() or {}
    if r.status_code == 200 and d.get('status') == 'empty' and not d.get('cart_session_id'):
        audit.ok('empty cart returns empty without new token')
    else:
        audit.bug(1, 'empty cart mints session', str(d))

    # 1B add one item
    item_a = {'product_id': 'p-a', 'variant_id': 'v-a', 'qty': 1, 'product_handle': 'prod-a'}
    r = client.post('/api/v1/shoplazza/cart-session', json={'branch': BRANCH, 'items': [item_a], 'mode': 'replace'})
    d = r.get_json() or {}
    tokens['cart'] = d.get('cart_session_id')
    if r.status_code == 200 and d.get('count') == 1 and tokens['cart']:
        audit.ok('first add creates cart session count=1')
    else:
        audit.bug(1, 'first add failed', str(d))

    # 1C official cart replace with qty 3 (simulate qty change on storefront)
    r = client.post('/api/v1/shoplazza/cart-session', json={
        'branch': BRANCH,
        'cart_session_id': tokens['cart'],
        'items': [{'product_id': 'p-a', 'variant_id': 'v-a', 'qty': 3}],
        'mode': 'replace',
    })
    d = r.get_json() or {}
    if d.get('count') == 3:
        audit.ok('replace sync preserves qty=3')
    else:
        audit.bug(1, 'replace qty wrong', f"expected 3 got {d.get('count')}")

    # 1D add second variant via replace full cart (2 SKUs)
    r = client.post('/api/v1/shoplazza/cart-session', json={
        'branch': BRANCH,
        'cart_session_id': tokens['cart'],
        'items': [
            {'product_id': 'p-a', 'variant_id': 'v-a', 'qty': 3},
            {'product_id': 'p-b', 'variant_id': 'v-b', 'qty': 1},
        ],
        'mode': 'replace',
    })
    d = r.get_json() or {}
    if d.get('count') == 4 and len(d.get('items') or []) == 2:
        audit.ok('multi-SKU cart count=4')
    else:
        audit.bug(1, 'multi-SKU cart wrong', str(d))

    # 1D.1 Buy Now must be isolated from any existing cart session/snapshot.
    r = client.post('/api/v1/checkout/session', json={
        'branch': BRANCH,
        'source': 'shoplazza_buy_now',
        'cart_session_id': tokens['cart'],
        'cart_snapshot': {'subtotal_cents': 999999, 'total_cents': 999999},
        'items': [{'product_id': 'p-buy', 'variant_id': 'v-buy', 'qty': 1}],
        'return_url': 'https://store.example.test/products/buy-now',
    })
    d = r.get_json() or {}
    buy_items = (d.get('cart') or {}).get('items') or []
    if r.status_code == 200 and len(buy_items) == 1 and buy_items[0].get('variant_id') == 'v-buy' and (d.get('cart') or {}).get('subtotal_cents') == 2500:
        audit.ok('Buy Now ignores existing cart session and stale cart snapshot')
        cleanup({'checkout': d.get('session_id')})
    else:
        audit.bug(1, 'Buy Now leaked cart session or snapshot', f'status={r.status_code} payload={d}')

    r = client.post('/api/v1/checkout/session', json={
        'branch': BRANCH,
        'source': 'shoplazza_native_checkout_buy_now',
        'cart_session_id': tokens['cart'],
        'cart_snapshot': {'subtotal_cents': 999999},
        'items': [{'product_id': 'p-buy-native', 'variant_id': 'v-buy-native', 'qty': 1}],
        'customer': {'full_name': 'Native Buyer', 'email': 'native@example.com', 'phone': '+15551230000'},
        'shipping_address': {'address1': '8 Native Rd', 'city': 'NY', 'country': 'US', 'zip': '10003'},
        'return_url': 'https://store.example.test/checkout/native',
    })
    d = r.get_json() or {}
    native_buy_items = (d.get('cart') or {}).get('items') or []
    native_customer = d.get('customer') or {}
    if (
        r.status_code == 200
        and len(native_buy_items) == 1
        and native_buy_items[0].get('variant_id') == 'v-buy-native'
        and (d.get('cart') or {}).get('subtotal_cents') == 2500
        and (native_customer.get('customer') or {}).get('email') == 'native@example.com'
        and (native_customer.get('shipping_address') or {}).get('address1') == '8 Native Rd'
    ):
        audit.ok('native checkout buy now fallback isolates cart and preserves customer snapshot')
        cleanup({'checkout': d.get('session_id')})
    else:
        audit.bug(1, 'native checkout buy now fallback leaked cart or lost customer', f'status={r.status_code} payload={d}')

    # 1E customer clicks checkout with tampered client items (should ignore)
    r = client.post('/api/v1/checkout/session', json={
        'branch': BRANCH,
        'cart_session_id': tokens['cart'],
        'items': [{'product_id': 'p-evil', 'variant_id': 'v-evil', 'qty': 99}],
        'return_url': 'https://store.example.test',
    })
    d = r.get_json() or {}
    tokens['checkout'] = d.get('session_id')
    cart_items = (d.get('cart') or {}).get('items') or []
    if r.status_code == 200 and len(cart_items) == 2 and sum(i.get('qty', 0) for i in cart_items) == 4:
        audit.ok('checkout uses server cart not tampered client items')
    else:
        audit.bug(1, 'checkout trusts client items', f'status={r.status_code} cart={cart_items}')

    # 1F checkout-start with ACTIVE cart must ignore tampered form items
    r = client.post('/api/v1/shoplazza/cart-session', json={
        'branch': BRANCH,
        'items': [
            {'product_id': 'p-a', 'variant_id': 'v-a', 'qty': 3},
            {'product_id': 'p-b', 'variant_id': 'v-b', 'qty': 1},
        ],
        'mode': 'replace',
    })
    active_cart = (r.get_json() or {}).get('cart_session_id')
    r = client.post(f'/b/{BRANCH}/checkout-start', data={
        'cart_session': active_cart,
        'items': json.dumps([{'product_id': 'p-evil', 'variant_id': 'v-evil', 'qty': 99}]),
    })
    html = r.get_data(as_text=True)
    if r.status_code == 200 and 'v-a' in html and 'v-b' in html and 'v-evil' not in html:
        audit.ok('checkout-start HTML embeds active server cart items only')
    else:
        audit.bug(1, 'checkout-start embeds tampered items', f'status={r.status_code} evil={"v-evil" in html}')

    # cleanup active cart used for 1F
    with app.app_context():
        row = ShoplazzaCartSession.query.filter_by(token=active_cart).first()
        if row:
            db.session.delete(row)
            db.session.commit()

    # 1G GET cart session after checkout marks checked_out
    r = client.get(f'/api/v1/shoplazza/cart-session/{tokens["cart"]}')
    if r.status_code == 410:
        audit.ok('cart session becomes unavailable after checkout')
    else:
        audit.bug(1, 'cart session still active after checkout', f'status={r.status_code}')

    # 1G.1 browser back to checkout-start after checkout should return to the store, not loop back to checkout
    r = client.get(f'/b/{BRANCH}/checkout-start?cart_session={tokens["cart"]}', follow_redirects=False)
    if r.status_code in (302, 303) and (r.headers.get('Location') or '') == 'https://store.example.test':
        audit.ok('checkout-start back navigation returns to store')
    else:
        audit.bug(1, 'checkout-start back navigation loops or loses cart', f'status={r.status_code} location={r.headers.get("Location")}')
    # 1G.1b current return_url should override an older/root return_url saved on the checkout session.
    full_back_url = 'https://store.example.test/products/widget?variant=1'
    r = client.get(
        f'/b/{BRANCH}/checkout-start?cart_session={tokens["cart"]}&return_url={quote(full_back_url, safe="")}',
        follow_redirects=False,
    )
    if r.status_code in (302, 303) and (r.headers.get('Location') or '') == full_back_url:
        audit.ok('checkout-start back navigation prefers current return_url')
    else:
        audit.bug(1, 'checkout-start back navigation ignores current return_url', f'status={r.status_code} location={r.headers.get("Location")}')

    # 1G.2 duplicate checkout API request should return the already-created checkout session
    r = client.post('/api/v1/checkout/session', json={
        'branch': BRANCH,
        'cart_session_id': tokens['cart'],
        'items': [{'product_id': 'p-evil', 'variant_id': 'v-evil', 'qty': 99}],
    })
    d = r.get_json() or {}
    if r.status_code == 200 and d.get('session_id') == tokens['checkout'] and d.get('reused') is True:
        audit.ok('duplicate checkout API request reuses existing checkout session')
    else:
        audit.bug(1, 'duplicate checkout API request fails checked_out cart', f'status={r.status_code} data={d}')

    # 1G.3 if the existing checkout expires, returning to checkout-start should create a fresh checkout
    with app.app_context():
        row = CheckoutSession.query.filter_by(token=tokens['checkout']).first()
        if row:
            row.expires_at = datetime.utcnow() - timedelta(minutes=1)
            db.session.commit()
    r = client.get(f'/b/{BRANCH}/checkout-start?cart_session={tokens["cart"]}', follow_redirects=False)
    html = r.get_data(as_text=True)
    if r.status_code == 200 and tokens['checkout'] not in html and 'createCheckoutSession' in html:
        audit.ok('expired checkout back navigation creates a fresh checkout')
    else:
        audit.bug(1, 'expired checkout back navigation does not recover', f'status={r.status_code} location={r.headers.get("Location")}')

    # 1H line-item id only must fail
    r = client.post('/api/v1/checkout/session', json={
        'branch': BRANCH,
        'items': [{'id': '298084_abc', 'product_id': 'p1', 'qty': 1}],
    })
    if r.status_code == 400:
        audit.ok('line-item id without variant_id rejected')
    else:
        audit.bug(1, 'line-item id accepted as variant', f'status={r.status_code}')

    cleanup(tokens)


def round2(audit: Audit, client):
    """Payment integrity, fee display, expired sessions."""
    print('\n=== ROUND 2: Payment + tamper + expiry ===')
    tokens = {}

    # create fresh cart + checkout
    r = client.post('/api/v1/shoplazza/cart-session', json={
        'branch': BRANCH,
        'items': [{'product_id': 'p-pay', 'variant_id': 'v-pay', 'qty': 2}],
        'mode': 'replace',
    })
    cart_token = (r.get_json() or {}).get('cart_session_id')
    tokens['cart'] = cart_token

    r = client.post('/api/v1/checkout/session', json={
        'branch': BRANCH,
        'cart_session_id': cart_token,
        'items': [{'product_id': 'p-pay', 'variant_id': 'v-pay', 'qty': 2}],
    })
    d = r.get_json() or {}
    tokens['checkout'] = d.get('session_id')
    cart = d.get('cart') or {}

    if cart.get('charge_total_cents') and cart.get('fee_amount_cents') is not None:
        if cart['charge_total_cents'] >= cart.get('total_cents', 0):
            audit.ok('checkout session exposes charge_total with fee fields')
        else:
            audit.bug(2, 'charge_total below total', str(cart))
    else:
        audit.bug(2, 'missing fee fields on session', str(cart))

    # GET session endpoint
    r = client.get(f'/api/v1/checkout/session/{tokens["checkout"]}')
    d = r.get_json() or {}
    if d.get('cart', {}).get('charge_total_cents'):
        audit.ok('GET checkout session includes charge_total')
    else:
        audit.bug(2, 'GET session missing charge_total', str(d.get('cart')))

    # Expired cart session
    with app.app_context():
        cart_row = ShoplazzaCartSession.query.filter_by(token=cart_token).first()
        if cart_row:
            cart_row.status = 'active'
            cart_row.expires_at = datetime.utcnow() - timedelta(minutes=1)
            db.session.commit()

    r = client.post('/api/v1/checkout/session', json={
        'branch': BRANCH,
        'cart_session_id': cart_token,
        'items': [{'product_id': 'p-pay', 'variant_id': 'v-pay', 'qty': 2}],
    })
    if r.status_code == 410:
        audit.ok('expired cart session rejected at checkout')
    else:
        audit.bug(2, 'expired cart session accepted', f'status={r.status_code}')

    # Re-create checkout for payment path test
    r = client.post('/api/v1/shoplazza/cart-session', json={
        'branch': BRANCH,
        'items': [{'product_id': 'p-pay', 'variant_id': 'v-pay', 'qty': 2}],
        'mode': 'replace',
    })
    cart_token2 = (r.get_json() or {}).get('cart_session_id')
    tokens['cart'] = cart_token2
    r = client.post('/api/v1/checkout/session', json={
        'branch': BRANCH,
        'cart_session_id': cart_token2,
        'items': [{'product_id': 'p-pay', 'variant_id': 'v-pay', 'qty': 2}],
    })
    checkout_token = (r.get_json() or {}).get('session_id')
    tokens['checkout'] = checkout_token

    # Payment with wrong amount should be overwritten server-side (we only test it reaches validation)
    pay_payload = {
        'branch_slug': BRANCH,
        'checkout_session_id': checkout_token,
        'order': {
            'merchant_order_id': f'AUDIT-TEST-{int(__import__("time").time() * 1000)}',
            'payment_amount': {'value': 1, 'currency': 'USD'},
            'payment_method': {
                'payment_data': {
                    'card_number': '4000000000000002',
                    'cvv': '123',
                    'expiry_month': '12',
                    'expiry_year': '30',
                    'card_holder_name': {'first_name': 'Test', 'last_name': 'User'},
                    'billing_address': {
                        'address1': '1 Main', 'city': 'NY', 'state': 'NY', 'country': 'US', 'zip_code': '10001',
                    },
                }
            },
            'shipping': {
                'shipping_name': {'first_name': 'Test', 'last_name': 'User'},
                'shipping_address': {
                    'address1': '1 Main', 'city': 'NY', 'state': 'NY', 'country': 'US', 'zip_code': '10001',
                },
                'email': 'test@example.com',
                'phone': '+15551234567',
            },
        },
    }
    r = client.post('/api/v1/payment', json=pay_payload)
    # Expect not 400 for amount=1 tamper if server recalculates; gateway may fail but amount should be fixed
    if r.status_code != 400 or 'Invalid payment amount' not in ((r.get_json() or {}).get('error') or ''):
        audit.ok('payment does not accept client tampered amount=1 as final (server recalc path)')
    else:
        audit.bug(2, 'payment rejects before server recalc', r.get_data(as_text=True)[:200])

    validation_payload = json.loads(json.dumps(pay_payload))
    validation_payload['order']['merchant_order_id'] = f'AUDIT-VALIDATION-{int(__import__("time").time() * 1000)}'
    validation_payload['env'] = {
        'browser_info': {
            'user_agent': 'AuditBrowser/1.0',
            'screen_height': 900,
            'screen_width': 1440,
            'time_zone_offset': 0,
        }
    }
    captured_gateway_payload = {}
    def fake_validation_gateway(payload, merchant_id, private_key):
        captured_gateway_payload.update(payload)
        return {
        'data': {
            'result': {
                'result_code': 'VALIDATION_ERROR',
                'result_message': 'Validation error occurred.',
                'details': {'field': 'billing_address.zip_code'},
            }
        }
        }
    with patch('app.get_provider_credentials', return_value={'merchant_id': 'audit-merchant', 'private_key': 'audit-private'}), \
            patch('app.call_diandianpay_api', side_effect=fake_validation_gateway):
        r = client.post('/api/v1/payment', json=validation_payload)
    with app.app_context():
        saved = PaymentOrder.query.filter_by(merchant_order_id=validation_payload['order']['merchant_order_id']).first()
        raw = json.loads(saved.gateway_response_raw or '{}') if saved else {}
        if r.status_code == 200 and saved and saved.result_code == 'VALIDATION_ERROR' and raw.get('data', {}).get('result', {}).get('details', {}).get('field') == 'billing_address.zip_code':
            audit.ok('payment validation errors save gateway raw diagnostics')
        else:
            audit.bug(2, 'payment validation diagnostics not saved', f'status={r.status_code} saved={saved.to_dict() if saved else None} raw={raw}')
    gateway_country = (((captured_gateway_payload.get('order') or {}).get('payment_method') or {}).get('payment_data') or {}).get('country')
    if gateway_country == 'US':
        audit.ok('payment payload includes top-level card country')
    else:
        audit.bug(2, 'payment payload missing top-level card country', f'country={gateway_country} payload={captured_gateway_payload}')
    gateway_payment_data = (((captured_gateway_payload.get('order') or {}).get('payment_method') or {}).get('payment_data') or {})
    gateway_shipping_name = ((captured_gateway_payload.get('order') or {}).get('shipping') or {}).get('shipping_name') or {}
    if gateway_payment_data.get('requires_3ds') is False and gateway_payment_data.get('card_holder_name', {}).get('full_name') and gateway_shipping_name.get('full_name'):
        audit.ok('payment payload aligns with standard branch required fields')
    else:
        audit.bug(2, 'payment payload differs from standard branch required fields', f'payment_data={gateway_payment_data} shipping_name={gateway_shipping_name}')

    # Successful Shoplazza payments must create a paid order in the exact branch store.
    r = client.post('/api/v1/shoplazza/cart-session', json={
        'branch': BRANCH,
        'items': [{'product_id': 'p-paid', 'variant_id': 'v-paid', 'qty': 1}],
        'mode': 'replace',
    })
    paid_cart = (r.get_json() or {}).get('cart_session_id')
    r = client.post('/api/v1/checkout/session', json={
        'branch': BRANCH,
        'cart_session_id': paid_cart,
        'items': [{'product_id': 'p-paid', 'variant_id': 'v-paid', 'qty': 1}],
    })
    paid_checkout = (r.get_json() or {}).get('session_id')
    paid_payload = json.loads(json.dumps(pay_payload))
    paid_payload['checkout_session_id'] = paid_checkout
    paid_payload['order']['merchant_order_id'] = f'AUDIT-PAID-{int(__import__("time").time() * 1000)}'
    writeback_call = {}
    with app.app_context():
        paid_branch = Branch.query.filter_by(slug=BRANCH).first()
        paid_branch.shoplazza_store_host = 'audit.myshoplaza.com'
        db.session.commit()

    def fake_success_gateway(payload, merchant_id, private_key):
        return {
            'data': {
                'result': {
                    'result_code': 'SUCCEEDED',
                    'result_message': 'Payment successful',
                    'result_status': 'S',
                }
            }
        }

    def fake_create_pending_order(branch, cart_summary, payment_order, local_order_id):
        writeback_call.update({
            'branch_slug': branch.slug,
            'items': cart_summary.get('items') or [],
            'total_cents': cart_summary.get('total_cents'),
            'local_order_id': local_order_id,
            'created_pending': True,
        })
        return {'order_id': 'SHOPLAZZA-AUDIT-ORDER'}

    def fake_mark_order_paid(branch, shoplazza_order_id, cart_summary, payment_order, local_order_id):
        writeback_call.update({
            'marked_paid': True,
            'marked_order_id': shoplazza_order_id,
            'paid_local_order_id': local_order_id,
        })
        return {
            'order_id': '2442955-IWO69475',
            'customer_order': {
                'order_id': '2442955-IWO69475',
                'order_no': '',
                'query_code': 'IWO69475',
                'display_id': 'IWO69475',
                'order_url': '/order/SHOPLAZZA-AUDIT-ORDER',
            },
        }

    with patch('app.get_provider_credentials', return_value={'merchant_id': 'audit-merchant', 'private_key': 'audit-private'}), \
            patch('app.call_diandianpay_api', side_effect=fake_success_gateway), \
            patch('shoplazza_client.create_pending_order', side_effect=fake_create_pending_order), \
            patch('shoplazza_client.mark_order_paid', side_effect=fake_mark_order_paid):
        r = client.post('/api/v1/payment', json=paid_payload)
    with app.app_context():
        saved = PaymentOrder.query.filter_by(merchant_order_id=paid_payload['order']['merchant_order_id']).first()
        checkout_row = CheckoutSession.query.filter_by(token=paid_checkout).first()
        response_order = (((r.get_json() or {}).get('data') or {}).get('result') or {}).get('shoplazza_order') or {}
        paid_branch = Branch.query.filter_by(slug=BRANCH).first()
        expected_order_host = (paid_branch.shoplazza_store_host or 'audit.myshoplaza.com').strip().replace('https://', '').replace('http://', '').strip('/')
        if (
            r.status_code == 200
            and saved
            and saved.result_code == 'SUCCEEDED'
            and saved.external_source == 'shoplazza'
            and saved.external_order_id == '2442955-IWO69475'
            and checkout_row
            and checkout_row.status == 'paid'
            and writeback_call.get('branch_slug') == BRANCH
            and writeback_call.get('items')
            and writeback_call.get('created_pending') is True
            and writeback_call.get('marked_paid') is True
            and response_order.get('display_id') == 'IWO69475'
            and response_order.get('query_code') == 'IWO69475'
            and response_order.get('order_url') == f'https://{expected_order_host}/order/SHOPLAZZA-AUDIT-ORDER'
        ):
            audit.ok('successful Shoplazza payment creates pending order then marks paid')
        else:
            audit.bug(2, 'successful Shoplazza payment did not create pending then mark paid', f'status={r.status_code} saved={saved.to_dict() if saved else None} checkout={checkout_row.status if checkout_row else None} call={writeback_call}')
    cleanup({'cart': paid_cart, 'checkout': paid_checkout})

    # 3DS return must recover from the browser callback instead of leaving the customer on a processing page until expiry.
    r = client.post('/api/v1/shoplazza/cart-session', json={
        'branch': BRANCH,
        'items': [{'product_id': 'p-3ds', 'variant_id': 'v-3ds', 'qty': 1}],
        'mode': 'replace',
    })
    three_ds_cart = (r.get_json() or {}).get('cart_session_id')
    r = client.post('/api/v1/checkout/session', json={
        'branch': BRANCH,
        'cart_session_id': three_ds_cart,
        'items': [{'product_id': 'p-3ds', 'variant_id': 'v-3ds', 'qty': 1}],
    })
    three_ds_checkout = (r.get_json() or {}).get('session_id')
    three_ds_payload = json.loads(json.dumps(pay_payload))
    three_ds_payload['checkout_session_id'] = three_ds_checkout
    three_ds_payload['order']['merchant_order_id'] = f'AUDIT-3DS-{int(__import__("time").time() * 1000)}'
    three_ds_writeback = {}

    def fake_3ds_gateway(payload, merchant_id, private_key):
        return {
            'data': {
                'result': {
                    'result_code': 'THREEDS_REQUIRED',
                    'result_message': '3DS required',
                    'payment_id': 'TRADE-3DS-AUDIT',
                    'next_action': {'redirect_url': 'https://3ds.example.test/auth'},
                }
            }
        }

    def fake_3ds_pending(branch, cart_summary, payment_order, local_order_id):
        return {'order_id': 'SHOPLAZZA-3DS-PENDING'}

    def fake_3ds_mark_paid(branch, shoplazza_order_id, cart_summary, payment_order, local_order_id):
        three_ds_writeback.update({
            'shoplazza_order_id': shoplazza_order_id,
            'items': cart_summary.get('items') or [],
            'local_order_id': local_order_id,
            'shipping_email': (payment_order.get('shipping') or {}).get('email'),
        })
        return {
            'order_id': '2442955-3DSOK',
            'customer_order': {
                'order_id': '2442955-3DSOK',
                'query_code': '3DSOK',
                'display_id': '3DSOK',
                'order_url': '/order/SHOPLAZZA-3DS-PENDING',
            },
        }

    with patch('app.get_provider_credentials', return_value={'merchant_id': 'audit-merchant', 'private_key': 'audit-private'}), \
            patch('app.call_diandianpay_api', side_effect=fake_3ds_gateway), \
            patch('shoplazza_client.create_pending_order', side_effect=fake_3ds_pending):
        r = client.post('/api/v1/payment', json=three_ds_payload)
    three_ds_order_id = three_ds_payload['order']['merchant_order_id']
    duplicate_3ds_payload = json.loads(json.dumps(three_ds_payload))
    duplicate_3ds_payload['order']['merchant_order_id'] = f'AUDIT-3DS-DUP-{int(__import__("time").time() * 1000)}'
    duplicate_3ds = client.post('/api/v1/payment', json=duplicate_3ds_payload)
    duplicate_3ds_json = duplicate_3ds.get_json() or {}
    status_before = client.get(f'/api/v1/payment/status/{three_ds_order_id}').get_json() or {}
    verify_resp = client.get(f'/payment-verify/{three_ds_order_id}', headers={'User-Agent': 'TikTok 1.0'})
    verify_bridge_html = client.get(f'/payment-verify/{three_ds_order_id}?bridge=1', headers={'User-Agent': 'TikTok 1.0'}).get_data(as_text=True)
    verify_event_resp = client.post('/api/v1/payment/verify-event', json={
        'merchant_order_id': three_ds_order_id,
        'event': 'verify_redirect_stalled',
        'detail': 'audit',
    })
    with patch('shoplazza_client.mark_order_paid', side_effect=fake_3ds_mark_paid):
        return_resp = client.get(
            f'/payment-return?source_order_no={quote(three_ds_order_id)}&order_status=1&trade_no=TRADE-3DS-AUDIT',
        )
    return_location = return_resp.headers.get('Location', '')
    status_after = client.get(f'/api/v1/payment/status/{three_ds_order_id}').get_json() or {}
    with app.app_context():
        three_ds_saved = PaymentOrder.query.filter_by(merchant_order_id=three_ds_order_id).first()
        three_ds_checkout_row = CheckoutSession.query.filter_by(token=three_ds_checkout).first()
        three_ds_raw = json.loads(three_ds_saved.gateway_response_raw or '{}') if three_ds_saved else {}
        three_ds_stalled_funnel = CheckoutScriptEvent.query.filter_by(
            branch_id=three_ds_saved.branch_id if three_ds_saved else 0,
            event='payment_3ds_redirect_stalled',
        ).filter(CheckoutScriptEvent.detail.like(f'{three_ds_order_id}%')).count()
    after_result = ((status_after.get('data') or {}).get('result') or {})
    if (
        r.status_code == 200
        and duplicate_3ds.status_code == 409
        and duplicate_3ds_json.get('merchant_order_id') == three_ds_order_id
        and (((status_before.get('data') or {}).get('result') or {}).get('result_code') == 'THREEDS_REQUIRED')
        and (((status_before.get('data') or {}).get('result') or {}).get('next_action') or {}).get('redirect_url') == f'/payment-verify/{three_ds_order_id}?bridge=1'
        and verify_resp.status_code in (302, 303)
        and verify_resp.headers.get('Location') == 'https://3ds.example.test/auth'
        and 'https://3ds.example.test/auth' in verify_bridge_html
        and 'id="verify-card" class="card"' in verify_bridge_html
        and '.fallback { display:none;' in verify_bridge_html
        and 'Secure bank verification' in verify_bridge_html
        and 'You will not be charged twice' in verify_bridge_html
        and verify_event_resp.status_code == 200
        and return_resp.status_code in (302, 303)
        and f'/b/{BRANCH}/' in return_location
        and f'session={quote(three_ds_checkout)}' in return_location
        and f'order={quote(three_ds_order_id)}' in return_location
        and three_ds_saved
        and three_ds_saved.status == 'SUCCEEDED'
        and three_ds_saved.requires_3ds is False
        and three_ds_checkout_row
        and three_ds_checkout_row.status == 'paid'
        and three_ds_writeback.get('shoplazza_order_id') == 'SHOPLAZZA-3DS-PENDING'
        and three_ds_writeback.get('items')
        and any(evt.get('event') == 'verify_page_loaded' for evt in (three_ds_raw.get('three_ds_events') or []))
        and any(evt.get('event') == 'verify_redirect_stalled' for evt in (three_ds_raw.get('three_ds_events') or []))
        and any(evt.get('event') == 'return_page_loaded' for evt in (three_ds_raw.get('three_ds_events') or []))
        and three_ds_stalled_funnel >= 1
        and after_result.get('result_code') == 'SUCCEEDED'
        and (after_result.get('shoplazza_order') or {}).get('query_code') == '3DSOK'
    ):
        audit.ok('3DS browser return polls status and marks Shoplazza order paid')
    else:
        audit.bug(2, '3DS browser return did not recover paid order', f'before={status_before} after={status_after} duplicate={duplicate_3ds.status_code}:{duplicate_3ds_json} saved={three_ds_saved.to_dict() if three_ds_saved else None} checkout={three_ds_checkout_row.status if three_ds_checkout_row else None} writeback={three_ds_writeback}')
    cleanup({'cart': three_ds_cart, 'checkout': three_ds_checkout})

    with app.app_context():
        processing_order = PaymentOrder(
            merchant_order_id='AUDIT-3DS-PROCESSING',
            currency='USD',
            amount_cents=100,
            status='THREEDS_REQUIRED',
            branch_id=Branch.query.filter_by(slug=BRANCH).first().id,
            provider_code='hitoppay',
        )
        db.session.add(processing_order)
        db.session.commit()
    client.get('/payment-return?source_order_no=AUDIT-3DS-PROCESSING&order_status=3')
    with app.app_context():
        processing_order = PaymentOrder.query.filter_by(merchant_order_id='AUDIT-3DS-PROCESSING').first()
        processing_ok = processing_order and processing_order.status == 'PROCESSING' and processing_order.result_code == 'PROCESSING'
        db.session.delete(processing_order)
        db.session.commit()
    if processing_ok:
        audit.ok('3DS processing callback is not treated as paid')
    else:
        audit.bug(2, '3DS processing callback was misclassified', 'order_status=3')

    with app.app_context():
        terminal_order = PaymentOrder(
            merchant_order_id='AUDIT-3DS-TERMINAL',
            currency='USD',
            amount_cents=100,
            status='SUCCEEDED',
            result_code='SUCCEEDED',
            result_message='Payment successful',
            branch_id=Branch.query.filter_by(slug=BRANCH).first().id,
            provider_code='hitoppay',
        )
        db.session.add(terminal_order)
        db.session.commit()
    client.get('/payment-return?order_no=AUDIT-3DS-TERMINAL&code=T0004&msg=late%20Invalid%20address')
    with app.app_context():
        terminal_order = PaymentOrder.query.filter_by(merchant_order_id='AUDIT-3DS-TERMINAL').first()
        terminal_ok = terminal_order and terminal_order.status == 'SUCCEEDED' and terminal_order.result_code == 'SUCCEEDED'
        db.session.delete(terminal_order)
        db.session.commit()
    if terminal_ok:
        audit.ok('3DS terminal success is not downgraded by late failure callback')
    else:
        audit.bug(2, '3DS terminal success was downgraded by late callback', '')

    with app.app_context():
        alias_order = PaymentOrder(
            merchant_order_id='AUDIT-3DS-ALIAS',
            currency='USD',
            amount_cents=100,
            status='THREEDS_REQUIRED',
            requires_3ds=True,
            redirect_url='https://3ds.example.test/alias',
            branch_id=Branch.query.filter_by(slug=BRANCH).first().id,
            provider_code='hitoppay',
        )
        db.session.add(alias_order)
        db.session.commit()
    client.get('/payment-return?order_no=AUDIT-3DS-ALIAS&code=T0004&msg=113029%2CInvalid%20address')
    with app.app_context():
        alias_order = PaymentOrder.query.filter_by(merchant_order_id='AUDIT-3DS-ALIAS').first()
        alias_ok = (
            alias_order
            and alias_order.status == 'FAILED'
            and alias_order.result_code == 'T0004'
            and 'Invalid address' in (alias_order.result_message or '')
            and alias_order.requires_3ds is False
        )
        db.session.delete(alias_order)
        db.session.commit()
    if alias_ok:
        audit.ok('3DS callback accepts Hitoppay order_no and msg aliases')
    else:
        audit.bug(2, '3DS callback alias fields were ignored', '')

    with app.app_context():
        stale_order = PaymentOrder(
            merchant_order_id='AUDIT-3DS-STALE',
            currency='USD',
            amount_cents=100,
            status='THREEDS_REQUIRED',
            result_code='THREEDS_REQUIRED',
            requires_3ds=True,
            redirect_url='https://3ds.example.test/stale',
            branch_id=Branch.query.filter_by(slug=BRANCH).first().id,
            provider_code='hitoppay',
            created_at=datetime.utcnow() - timedelta(minutes=31),
        )
        db.session.add(stale_order)
        db.session.commit()
    stale_status = client.get('/api/v1/payment/status/AUDIT-3DS-STALE').get_json() or {}
    with app.app_context():
        stale_order = PaymentOrder.query.filter_by(merchant_order_id='AUDIT-3DS-STALE').first()
        stale_ok = (
            stale_order
            and stale_order.status == 'FAILED'
            and stale_order.result_code == 'THREEDS_EXPIRED'
            and stale_order.requires_3ds is False
            and not stale_order.redirect_url
            and (((stale_status.get('data') or {}).get('result') or {}).get('result_code') == 'THREEDS_EXPIRED')
        )
        db.session.delete(stale_order)
        db.session.commit()
    if stale_ok:
        audit.ok('stale 3DS orders expire through status polling')
    else:
        audit.bug(2, 'stale 3DS order did not expire safely', f'status={stale_status}')

    r = client.post('/api/v1/shoplazza/cart-session', json={
        'branch': BRANCH,
        'items': [{'product_id': 'p-native-pending', 'variant_id': 'v-native-pending', 'qty': 1}],
        'mode': 'replace',
    })
    native_cart = (r.get_json() or {}).get('cart_session_id')
    r = client.post('/api/v1/checkout/session', json={
        'branch': BRANCH,
        'cart_session_id': native_cart,
        'items': [{'product_id': 'p-native-pending', 'variant_id': 'v-native-pending', 'qty': 1}],
    })
    native_checkout = (r.get_json() or {}).get('session_id')
    native_pending_call = {}

    def fake_native_pending(branch, cart_summary, payment_order, local_order_id):
        native_pending_call.update({
            'branch_slug': branch.slug,
            'email': (payment_order.get('shipping') or {}).get('email'),
            'address1': ((payment_order.get('shipping') or {}).get('shipping_address') or {}).get('address1'),
            'local_order_id': local_order_id,
        })
        return {'order_id': 'SHOPLAZZA-NATIVE-PENDING'}

    with patch('shoplazza_client.create_pending_order', side_effect=fake_native_pending):
        r = client.post(f'/api/v1/checkout/session/{native_checkout}/customer', json={
            'customer': {'full_name': 'Native Pending', 'email': 'native@example.com', 'phone': '+15550000001'},
            'shipping_address': {'address1': '9 Native St', 'city': 'NY', 'state': 'NY', 'country': 'US', 'zip_code': '10002'},
        })
    with app.app_context():
        checkout_row = CheckoutSession.query.filter_by(token=native_checkout).first()
        if (
            r.status_code == 200
            and checkout_row
            and checkout_row.shoplazza_pending_order_id == 'SHOPLAZZA-NATIVE-PENDING'
            and native_pending_call.get('email') == 'native@example.com'
            and native_pending_call.get('address1') == '9 Native St'
        ):
            audit.ok('Shoplazza checkout customer save creates native-like pending order')
        else:
            audit.bug(2, 'Shoplazza checkout customer save did not create pending order', f'status={r.status_code} body={r.get_json()} row={checkout_row.shoplazza_pending_order_id if checkout_row else None} call={native_pending_call}')

    native_update_call = {}

    def fake_native_update(branch, shoplazza_order_id, cart_summary, payment_order, local_order_id):
        native_update_call.update({
            'order_id': shoplazza_order_id,
            'address1': ((payment_order.get('shipping') or {}).get('shipping_address') or {}).get('address1'),
            'local_order_id': local_order_id,
        })
        return {'order_id': shoplazza_order_id}

    with patch('shoplazza_client.create_pending_order', side_effect=AssertionError('second customer save must update existing order')), \
            patch('shoplazza_client.update_pending_order', side_effect=fake_native_update):
        r = client.post(f'/api/v1/checkout/session/{native_checkout}/customer', json={
            'customer': {'full_name': 'Native Pending', 'email': 'native@example.com', 'phone': '+15550000001'},
            'shipping_address': {'address1': '10 Native St', 'city': 'NY', 'state': 'NY', 'country': 'US', 'zip_code': '10002'},
        })
    if (
        r.status_code == 200
        and native_update_call.get('order_id') == 'SHOPLAZZA-NATIVE-PENDING'
        and native_update_call.get('address1') == '10 Native St'
    ):
        audit.ok('Shoplazza checkout customer save updates existing pending order')
    else:
        audit.bug(2, 'Shoplazza checkout customer save did not update pending order', f'status={r.status_code} body={r.get_json()} call={native_update_call}')

    native_pay_payload = json.loads(json.dumps(pay_payload))
    native_pay_payload['checkout_session_id'] = native_checkout
    native_pay_payload['order']['merchant_order_id'] = f'AUDIT-NATIVE-PAY-{int(__import__("time").time() * 1000)}'
    native_pay_payload['order']['shipping']['email'] = 'native@example.com'
    native_pay_payload['order']['shipping']['shipping_address']['address1'] = '9 Native St'
    native_mark_call = {}

    def fake_native_mark_paid(branch, shoplazza_order_id, cart_summary, payment_order, local_order_id):
        native_mark_call.update({'order_id': shoplazza_order_id, 'local_order_id': local_order_id})
        return {'order_id': shoplazza_order_id}

    with patch('app.get_provider_credentials', return_value={'merchant_id': 'audit-merchant', 'private_key': 'audit-private'}), \
            patch('app.call_diandianpay_api', side_effect=fake_success_gateway), \
            patch('shoplazza_client.create_pending_order', side_effect=AssertionError('payment must reuse pre-created pending order')), \
            patch('shoplazza_client.mark_order_paid', side_effect=fake_native_mark_paid):
        r = client.post('/api/v1/payment', json=native_pay_payload)
    with app.app_context():
        saved = PaymentOrder.query.filter_by(merchant_order_id=native_pay_payload['order']['merchant_order_id']).first()
        if (
            r.status_code == 200
            and saved
            and saved.result_code == 'SUCCEEDED'
            and saved.external_order_id == 'SHOPLAZZA-NATIVE-PENDING'
            and native_mark_call.get('order_id') == 'SHOPLAZZA-NATIVE-PENDING'
        ):
            audit.ok('Shoplazza payment reuses native-like pending order')
        else:
            audit.bug(2, 'Shoplazza payment did not reuse pre-created pending order', f'status={r.status_code} saved={saved.to_dict() if saved else None} mark={native_mark_call}')
    cleanup({'cart': native_cart, 'checkout': native_checkout})

    r = client.post('/api/v1/shoplazza/cart-session', json={
        'branch': BRANCH,
        'items': [{'product_id': 'p-test-card', 'variant_id': 'v-test-card', 'qty': 1}],
        'mode': 'replace',
    })
    test_card_cart = (r.get_json() or {}).get('cart_session_id')
    r = client.post('/api/v1/checkout/session', json={
        'branch': BRANCH,
        'cart_session_id': test_card_cart,
        'items': [{'product_id': 'p-test-card', 'variant_id': 'v-test-card', 'qty': 1}],
    })
    test_card_checkout = (r.get_json() or {}).get('session_id')
    test_card_payload = json.loads(json.dumps(pay_payload))
    test_card_payload['checkout_session_id'] = test_card_checkout
    test_card_payload['order']['merchant_order_id'] = f'AUDIT-TEST-CARD-{int(__import__("time").time() * 1000)}'
    test_card_payload['order']['payment_method']['payment_data']['card_number'] = '4242424242424242'
    test_card_writeback = {}

    def fake_test_card_pending(branch, cart_summary, payment_order, local_order_id):
        test_card_writeback.update({
            'branch_slug': branch.slug,
            'items': cart_summary.get('items') or [],
            'local_order_id': local_order_id,
            'created_pending': True,
        })
        return {'order_id': 'SHOPLAZZA-TEST-CARD-ORDER'}

    def fake_test_card_mark_paid(branch, shoplazza_order_id, cart_summary, payment_order, local_order_id):
        test_card_writeback.update({
            'marked_paid': True,
            'marked_order_id': shoplazza_order_id,
        })
        return {'order_id': shoplazza_order_id}

    with patch.dict('os.environ', {'ZF_ENABLE_TEST_SUCCESS_CARD': 'true'}, clear=False), \
            patch('app.get_provider_credentials', return_value={'merchant_id': '', 'private_key': ''}), \
            patch('app.call_diandianpay_api', side_effect=AssertionError('real gateway should not be called for test card')), \
            patch('shoplazza_client.create_pending_order', side_effect=fake_test_card_pending), \
            patch('shoplazza_client.mark_order_paid', side_effect=fake_test_card_mark_paid):
        r = client.post('/api/v1/payment', json=test_card_payload)
    with app.app_context():
        saved = PaymentOrder.query.filter_by(merchant_order_id=test_card_payload['order']['merchant_order_id']).first()
        checkout_row = CheckoutSession.query.filter_by(token=test_card_checkout).first()
        raw = json.loads(saved.gateway_response_raw or '{}') if saved else {}
        if (
            r.status_code == 200
            and saved
            and saved.result_code == 'SUCCEEDED'
            and raw.get('data', {}).get('result', {}).get('test_mode') is True
            and saved.external_order_id == 'SHOPLAZZA-TEST-CARD-ORDER'
            and checkout_row
            and checkout_row.status == 'paid'
            and test_card_writeback.get('branch_slug') == BRANCH
            and test_card_writeback.get('items')
            and test_card_writeback.get('created_pending') is True
            and test_card_writeback.get('marked_paid') is True
        ):
            audit.ok('env-gated test success card creates pending then marks paid without real gateway')
        else:
            audit.bug(2, 'test success card did not complete normal paid flow', f'status={r.status_code} saved={saved.to_dict() if saved else None} checkout={checkout_row.status if checkout_row else None} raw={raw} call={test_card_writeback}')
    cleanup({'cart': test_card_cart, 'checkout': test_card_checkout})

    r = client.post('/api/v1/shoplazza/cart-session', json={
        'branch': BRANCH,
        'items': [{'product_id': 'p-fail-writeback', 'variant_id': 'v-fail-writeback', 'qty': 1}],
        'mode': 'replace',
    })
    fail_cart = (r.get_json() or {}).get('cart_session_id')
    r = client.post('/api/v1/checkout/session', json={
        'branch': BRANCH,
        'cart_session_id': fail_cart,
        'items': [{'product_id': 'p-fail-writeback', 'variant_id': 'v-fail-writeback', 'qty': 1}],
    })
    fail_checkout = (r.get_json() or {}).get('session_id')
    fail_payload = json.loads(json.dumps(pay_payload))
    fail_payload['checkout_session_id'] = fail_checkout
    fail_payload['order']['merchant_order_id'] = f'AUDIT-WRITEBACK-FAIL-{int(__import__("time").time() * 1000)}'

    with patch('app.get_provider_credentials', return_value={'merchant_id': 'audit-merchant', 'private_key': 'audit-private'}), \
            patch('app.call_diandianpay_api', side_effect=fake_success_gateway), \
            patch('shoplazza_client.create_pending_order', return_value={'order_id': 'SHOPLAZZA-WRITEBACK-FAIL'}), \
            patch('shoplazza_client.mark_order_paid', side_effect=ValueError('Shoplazza API returned HTTP 422: payment_line invalid')):
        r = client.post('/api/v1/payment', json=fail_payload)
    with app.app_context():
        saved = PaymentOrder.query.filter_by(merchant_order_id=fail_payload['order']['merchant_order_id']).first()
        if (
            r.status_code == 200
            and saved
            and saved.result_code == 'SUCCEEDED'
            and not (saved.error_details or '').strip()
            and 'Shoplazza writeback failed: ValueError' in (saved.shoplazza_writeback_error or '')
        ):
            audit.ok('Shoplazza writeback errors are stored separately from gateway errors')
        else:
            audit.bug(2, 'Shoplazza writeback error polluted gateway diagnostics', f'status={r.status_code} saved={saved.to_dict() if saved else None}')
    cleanup({'cart': fail_cart, 'checkout': fail_checkout})

    r = client.post('/api/v1/shoplazza/cart-session', json={
        'branch': BRANCH,
        'items': [{'product_id': 'p-pending-fail', 'variant_id': 'v-pending-fail', 'qty': 1}],
        'mode': 'replace',
    })
    pending_fail_cart = (r.get_json() or {}).get('cart_session_id')
    r = client.post('/api/v1/checkout/session', json={
        'branch': BRANCH,
        'cart_session_id': pending_fail_cart,
        'items': [{'product_id': 'p-pending-fail', 'variant_id': 'v-pending-fail', 'qty': 1}],
    })
    pending_fail_checkout = (r.get_json() or {}).get('session_id')
    pending_fail_payload = json.loads(json.dumps(pay_payload))
    pending_fail_payload['checkout_session_id'] = pending_fail_checkout
    pending_fail_payload['order']['merchant_order_id'] = f'AUDIT-PENDING-FAIL-{int(__import__("time").time() * 1000)}'
    pending_fail_call = {}

    def fake_failed_gateway(payload, merchant_id, private_key):
        return {'error': {'code': 'DO_NOT_HONOR', 'message': 'Issuer declined'}}

    def fake_pending_before_failed_payment(branch, cart_summary, payment_order, local_order_id):
        pending_fail_call['created_pending'] = True
        return {'order_id': 'SHOPLAZZA-PENDING-FAILED-PAYMENT'}

    with patch('app.get_provider_credentials', return_value={'merchant_id': 'audit-merchant', 'private_key': 'audit-private'}), \
            patch('app.call_diandianpay_api', side_effect=fake_failed_gateway), \
            patch('shoplazza_client.create_pending_order', side_effect=fake_pending_before_failed_payment), \
            patch('shoplazza_client.mark_order_paid', side_effect=AssertionError('failed payment must not be marked paid')):
        r = client.post('/api/v1/payment', json=pending_fail_payload)
    with app.app_context():
        saved = PaymentOrder.query.filter_by(merchant_order_id=pending_fail_payload['order']['merchant_order_id']).first()
        failed_return_resp = client.get(
            f'/payment-return?source_order_no={quote(pending_fail_payload["order"]["merchant_order_id"])}&order_status=0&message=Issuer%20declined',
        )
        failed_return_location = failed_return_resp.headers.get('Location', '')
        if (
            r.status_code == 402
            and saved
            and saved.status == 'FAILED'
            and saved.external_source == 'shoplazza'
            and saved.external_order_id == 'SHOPLAZZA-PENDING-FAILED-PAYMENT'
            and pending_fail_call.get('created_pending') is True
            and failed_return_resp.status_code in (302, 303)
            and f'/b/{BRANCH}/' in failed_return_location
            and f'session={quote(pending_fail_checkout)}' in failed_return_location
            and 'payment_return=failed' in failed_return_location
        ):
            audit.ok('failed Shoplazza payment leaves pre-created order pending and returns to checkout')
        else:
            audit.bug(2, 'failed Shoplazza payment did not preserve pending order or return to checkout', f'status={r.status_code} saved={saved.to_dict() if saved else None} call={pending_fail_call} return={failed_return_resp.status_code} loc={failed_return_location}')
    cleanup({'cart': pending_fail_cart, 'checkout': pending_fail_checkout})

    # Direct payload audit: mark-paid call must include payment_line gateway and transaction reference.
    api_calls = []
    api_paid_state = {'paid': False}

    def fake_shop_api(branch, method, path, **kwargs):
        api_calls.append((method, path, kwargs.get('json') or {}))
        if method == 'POST' and path == '/orders':
            return {'order': {'id': 'spz-order-1'}}
        if method == 'GET' and path == '/orders/spz-order-1':
            return {'order': {
                'id': 'spz-order-1',
                'financial_status': 'paid' if api_paid_state['paid'] else 'waiting',
                'payment_status': 'paid' if api_paid_state['paid'] else 'waiting',
                'total': '34.99',
                'paid_total': '34.99' if api_paid_state['paid'] else '0.00',
            }}
        if method == 'PUT' and path == '/orders/spz-order-1':
            api_paid_state['paid'] = True
            return {'order': {'id': 'spz-order-1', 'financial_status': 'paid', 'payment_status': 'paid', 'paid_total': '34.99', 'total': '34.99'}}
        return {'ok': True}

    with app.app_context():
        branch = Branch.query.filter_by(slug=BRANCH).first()
        branch.shoplazza_payment_channel_name = '手动标记支付'
        branch.shoplazza_payment_channel = 'markpay'
        branch.shoplazza_payment_method = 'markpay'
        branch.shoplazza_store_host = branch.shoplazza_store_host or 'audit.myshoplaza.com'
        db.session.commit()
        summary = {
            'items': [{'product_id': 'p1', 'variant_id': 'v1', 'qty': 1, 'price_cents': 2500, 'line_cents': 2500, 'name': 'Audit Product', 'variant': 'Blue', 'product_handle': 'audit-product'}],
            'currency': 'USD',
            'shipping_label': 'Standard Shipping',
            'shipping_cents': 999,
            'total_discount_cents': 1200,
            'checkout_discount_cents': 0,
            'total_cents': 3499,
        }
        with patch.object(shoplazza_client, 'branch_api_ready', return_value=True), \
                patch.object(shoplazza_client, '_api_request', side_effect=fake_shop_api):
            shoplazza_client.create_paid_order(branch, summary, paid_payload['order'], 'LOCAL-ORDER-1')
    create_payload = next((body for _, path, body in api_calls if path == '/orders'), {})
    create_order_body = create_payload.get('order') or create_payload
    create_line = (create_order_body.get('line_items') or [{}])[0]
    if (
        create_line.get('price') == '25.00'
        and create_line.get('use_discount') is False
        and create_order_body.get('sub_total') == '25.00'
        and create_order_body.get('total_price') == '34.99'
        and 'financial_status' not in create_order_body
        and 'payment_status' not in create_order_body
        and create_order_body.get('currency_code') == 'USD'
        and create_order_body.get('discount') == '0.00'
        and create_order_body.get('total_discount') == '0.00'
    ):
        audit.ok('Shoplazza create order uses verified order totals without duplicate store discount')
    else:
        audit.bug(2, 'Shoplazza create order order-total payload unsafe', f'payload={create_payload}')
    if (
        create_line.get('product_title') == 'Audit Product'
        and create_line.get('product_url')
        and create_line.get('image')
        and create_line.get('product_handle') == 'audit-product'
        and create_line.get('note') == ''
        and create_line.get('fulfillment_status') == 'waiting'
        and create_line.get('total') == '25.00'
        and create_line.get('compare_at_price') == '25.00'
    ):
        audit.ok('Shoplazza create order includes required product compatibility fields')
    else:
        audit.bug(2, 'Shoplazza create order missing product compatibility fields', f'line={create_line} payload={create_payload}')
    customer = create_order_body.get('customer') or {}
    shipping_address = create_order_body.get('shipping_address') or {}
    billing_address = create_order_body.get('billing_address') or {}
    if (
        create_order_body.get('email') == 'test@example.com'
        and create_order_body.get('phone') == '+15551234567'
        and customer.get('email') == 'test@example.com'
        and customer.get('phone') == '+15551234567'
        and shipping_address.get('address1') == '1 Main'
        and shipping_address.get('zip') == '10001'
        and shipping_address.get('country') == 'United States'
        and shipping_address.get('country_code') == 'US'
        and shipping_address.get('phone_area_code') == '1'
        and shipping_address.get('phone') == '15551234567'
        and shipping_address.get('phone_local') == '5551234567'
        and billing_address.get('address1') == '1 Main'
        and billing_address.get('zip') == '10001'
        and billing_address.get('phone_area_code') == '1'
        and billing_address.get('phone') == '15551234567'
        and billing_address.get('phone_local') == '5551234567'
        and create_line.get('title') == 'Audit Product'
    ):
        audit.ok('Shoplazza create order includes customer contact and address details')
    else:
        audit.bug(2, 'Shoplazza create order missing customer/address details', f'payload={create_payload}')
    invalid_phone_order = json.loads(json.dumps(paid_payload['order']))
    invalid_phone_order['shipping']['phone'] = '12345'
    invalid_phone_order['shipping']['shipping_address']['phone'] = '12345'
    invalid_phone_order['payment_method']['payment_data']['billing_address']['phone'] = '12345'
    with app.app_context():
        branch = Branch.query.filter_by(slug=BRANCH).first()
        with patch.object(shoplazza_client, 'branch_api_ready', return_value=True):
            invalid_phone_body, _, _, invalid_billing = shoplazza_client._shoplazza_order_payload(
                branch, summary, invalid_phone_order, 'LOCAL-ORDER-BAD-PHONE', paid=False
            )
    if (
        invalid_phone_body.get('phone') == '+12128675309'
        and (invalid_phone_body.get('customer') or {}).get('phone') == '+12128675309'
        and (invalid_phone_body.get('shipping_address') or {}).get('phone_area_code') == '1'
        and (invalid_phone_body.get('shipping_address') or {}).get('phone') == '12128675309'
        and (invalid_phone_body.get('shipping_address') or {}).get('phone_local') == '2128675309'
        and (invalid_phone_body.get('billing_address') or {}).get('phone_area_code') == '1'
        and (invalid_phone_body.get('billing_address') or {}).get('phone') == '12128675309'
        and (invalid_phone_body.get('billing_address') or {}).get('phone_local') == '2128675309'
        and (invalid_billing or {}).get('phone_area_code') == '1'
        and (invalid_billing or {}).get('phone') == '12128675309'
        and (invalid_billing or {}).get('phone_local') == '2128675309'
    ):
        audit.ok('Shoplazza writeback replaces invalid phone with safe fallback')
    else:
        audit.bug(2, 'Shoplazza writeback phone fallback failed', f'payload={invalid_phone_body} billing={invalid_billing}')
    oh_phone_order = json.loads(json.dumps(paid_payload['order']))
    oh_phone_order['shipping']['phone'] = ''
    oh_phone_order['shipping']['shipping_address']['phone'] = ''
    oh_phone_order['shipping']['shipping_address']['state'] = 'OH'
    oh_phone_order['payment_method']['payment_data']['billing_address']['phone'] = ''
    oh_phone_order['payment_method']['payment_data']['billing_address']['state'] = 'OH'
    with app.app_context():
        branch = Branch.query.filter_by(slug=BRANCH).first()
        with patch.object(shoplazza_client, 'branch_api_ready', return_value=True):
            oh_phone_body, _, _, oh_billing = shoplazza_client._shoplazza_order_payload(
                branch, summary, oh_phone_order, 'LOCAL-ORDER-OH-PHONE', paid=False
            )
    if (
        oh_phone_body.get('phone') == '+16148675309'
        and (oh_phone_body.get('shipping_address') or {}).get('phone_area_code') == '1'
        and (oh_phone_body.get('shipping_address') or {}).get('phone') == '16148675309'
        and (oh_phone_body.get('shipping_address') or {}).get('phone_local') == '6148675309'
        and (oh_billing or {}).get('phone') == '16148675309'
        and (oh_billing or {}).get('phone_local') == '6148675309'
    ):
        audit.ok('Shoplazza writeback uses state-aware US fallback phone')
    else:
        audit.bug(2, 'Shoplazza writeback state fallback phone failed', f'payload={oh_phone_body} billing={oh_billing}')
    mismatch_phone_order = json.loads(json.dumps(paid_payload['order']))
    mismatch_phone_order['shipping']['phone'] = '+15551234567'
    mismatch_phone_order['shipping']['shipping_address']['country'] = 'GB'
    mismatch_phone_order['shipping']['shipping_address']['phone'] = '+15551234567'
    mismatch_phone_order['payment_method']['payment_data']['billing_address']['country'] = 'GB'
    mismatch_phone_order['payment_method']['payment_data']['billing_address']['phone'] = '+15551234567'
    with app.app_context():
        branch = Branch.query.filter_by(slug=BRANCH).first()
        with patch.object(shoplazza_client, 'branch_api_ready', return_value=True):
            mismatch_phone_body, _, _, mismatch_billing = shoplazza_client._shoplazza_order_payload(
                branch, summary, mismatch_phone_order, 'LOCAL-ORDER-MISMATCH-PHONE', paid=False
            )
    if (
        mismatch_phone_body.get('phone') == '+447700900000'
        and (mismatch_phone_body.get('customer') or {}).get('phone') == '+447700900000'
        and (mismatch_phone_body.get('shipping_address') or {}).get('country_code') == 'GB'
        and (mismatch_phone_body.get('shipping_address') or {}).get('phone_area_code') == '44'
        and (mismatch_phone_body.get('shipping_address') or {}).get('phone') == '447700900000'
        and (mismatch_phone_body.get('shipping_address') or {}).get('phone_local') == '7700900000'
        and (mismatch_phone_body.get('billing_address') or {}).get('phone_area_code') == '44'
        and (mismatch_billing or {}).get('phone_area_code') == '44'
    ):
        audit.ok('Shoplazza writeback aligns phone area code with shipping country')
    else:
        audit.bug(2, 'Shoplazza writeback phone country mismatch not corrected', f'payload={mismatch_phone_body} billing={mismatch_billing}')
    de_phone_order = json.loads(json.dumps(paid_payload['order']))
    de_phone_order['shipping']['phone'] = '+15551234567'
    de_phone_order['shipping']['shipping_address']['country'] = 'DE'
    de_phone_order['shipping']['shipping_address']['phone'] = '+15551234567'
    de_phone_order['payment_method']['payment_data']['billing_address']['country'] = 'DE'
    de_phone_order['payment_method']['payment_data']['billing_address']['phone'] = '+15551234567'
    with app.app_context():
        branch = Branch.query.filter_by(slug=BRANCH).first()
        with patch.object(shoplazza_client, 'branch_api_ready', return_value=True):
            de_phone_body, _, _, de_billing = shoplazza_client._shoplazza_order_payload(
                branch, summary, de_phone_order, 'LOCAL-ORDER-DE-PHONE', paid=False
            )
    if (
        de_phone_body.get('phone') == '+49234567890'
        and (de_phone_body.get('customer') or {}).get('phone') == '+49234567890'
        and (de_phone_body.get('shipping_address') or {}).get('country_code') == 'DE'
        and (de_phone_body.get('shipping_address') or {}).get('phone_area_code') == '49'
        and (de_phone_body.get('shipping_address') or {}).get('phone') == '49234567890'
        and (de_phone_body.get('shipping_address') or {}).get('phone_local') == '234567890'
        and (de_billing or {}).get('phone_area_code') == '49'
    ):
        audit.ok('Shoplazza writeback uses non-US dial code fallback by country')
    else:
        audit.bug(2, 'Shoplazza writeback non-US phone fallback wrong', f'payload={de_phone_body} billing={de_billing}')

    single_name_order = json.loads(json.dumps(paid_payload['order']))
    single_name_order['shipping']['shipping_name'] = {'first_name': 'wen', 'last_name': '', 'full_name': 'wen'}
    single_name_order['payment_method']['payment_data']['card_holder_name'] = {'first_name': 'wen', 'last_name': '', 'full_name': 'wen'}
    with app.app_context():
        branch = Branch.query.filter_by(slug=BRANCH).first()
        with patch.object(shoplazza_client, 'branch_api_ready', return_value=True):
            single_name_body, _, _, single_name_billing = shoplazza_client._shoplazza_order_payload(
                branch, summary, single_name_order, 'LOCAL-ORDER-SINGLE-NAME', paid=False
            )
    single_shipping = single_name_body.get('shipping_address') or {}
    single_customer = single_name_body.get('customer') or {}
    if (
        single_shipping.get('first_name') == 'wen'
        and single_shipping.get('last_name') == ''
        and single_shipping.get('name') == 'wen'
        and single_customer.get('first_name') == 'wen'
        and single_customer.get('last_name') == ''
        and (single_name_billing or {}).get('first_name') == 'wen'
        and (single_name_billing or {}).get('last_name') == ''
    ):
        audit.ok('Shoplazza writeback does not duplicate single-word customer names')
    else:
        audit.bug(2, 'Shoplazza writeback duplicated single-word customer name', f'payload={single_name_body} billing={single_name_billing}')
    retry_calls = []

    def fake_phone_retry_api(branch, method, path, **kwargs):
        retry_calls.append((method, path, kwargs.get('json') or {}))
        if path == '/orders' and len(retry_calls) == 1:
            raise ValueError("Shoplazza API returned HTTP 500: {'message': 'Shipping address is invalid Phone number does not match country code.'}")
        if path == '/orders':
            return {'order': {'id': 'spz-phone-retry-ok'}}
        if method == 'GET' and path == '/orders/spz-phone-retry-ok':
            return {'order': {'id': 'spz-phone-retry-ok', 'financial_status': 'paid', 'payment_status': 'paid'}}
        if path.endswith('/payment/success'):
            return {'ok': True}
        return {'ok': True}

    with app.app_context():
        branch = Branch.query.filter_by(slug=BRANCH).first()
        with patch.object(shoplazza_client, 'branch_api_ready', return_value=True), \
                patch.object(shoplazza_client, '_api_request', side_effect=fake_phone_retry_api):
            retry_result = shoplazza_client.create_paid_order(branch, summary, paid_payload['order'], 'LOCAL-ORDER-PHONE-RETRY')
    retry_second_order = ((retry_calls[1][2] or {}).get('order') or {}) if len(retry_calls) > 1 else {}
    if (
        retry_result.get('order_id') == 'spz-phone-retry-ok'
        and len([c for c in retry_calls if c[1] == '/orders']) >= 2
        and (retry_second_order.get('shipping_address') or {}) != (retry_calls[0][2].get('order') or {}).get('shipping_address')
    ):
        audit.ok('Shoplazza create order retries alternate phone payload formats')
    else:
        audit.bug(2, 'Shoplazza phone payload retry failed', f'calls={retry_calls} result={retry_result}')
    nested_order_calls = []

    def fake_nested_order_api(branch, method, path, **kwargs):
        nested_order_calls.append((method, path, kwargs.get('json') or {}))
        if path == '/orders':
            return {'data': {'order': {'id': 'spz-nested-order-id'}}}
        if method == 'GET' and path == '/orders/spz-nested-order-id':
            return {'order': {'id': 'spz-nested-order-id', 'financial_status': 'paid', 'payment_status': 'paid'}}
        if path.endswith('/payment/success'):
            return {'ok': True}
        return {'ok': True}

    with app.app_context():
        branch = Branch.query.filter_by(slug=BRANCH).first()
        with patch.object(shoplazza_client, 'branch_api_ready', return_value=True), \
                patch.object(shoplazza_client, '_api_request', side_effect=fake_nested_order_api):
            nested_result = shoplazza_client.create_paid_order(branch, summary, paid_payload['order'], 'LOCAL-NESTED-ORDER')
    if nested_result.get('order_id') == 'spz-nested-order-id' and any('/spz-nested-order-id/payment/success' in c[1] for c in nested_order_calls):
        audit.ok('Shoplazza create order extracts nested response order id')
    else:
        audit.bug(2, 'Shoplazza nested order id was not extracted', f'result={nested_result} calls={nested_order_calls}')

    shipping_line = create_order_body.get('shipping_line') or {}
    price_info = create_order_body.get('price_info') or {}
    if (
        'order' in create_payload
        and create_order_body.get('currency') == 'USD'
        and create_order_body.get('tags') == ['external-checkout', 'paid']
        and shipping_line.get('title') == 'Standard Shipping'
        and shipping_line.get('price') == '9.99'
        and shipping_line.get('shipping_name') == 'Standard Shipping'
        and shipping_line.get('shipping_price') == '9.99'
        and shipping_line.get('name') == 'Standard Shipping'
        and 'shipping_price' in (shipping_line.get('extra_info') or '')
        and shipping_line.get('delivery_method') == 0
        and (create_order_body.get('shipping_lines') or [{}])[0].get('price') == '9.99'
        and price_info.get('total_shipping_price') == '9.99'
        and create_order_body.get('total_shipping') == '9.99'
        and create_order_body.get('code_discount_total') == '0.00'
        and create_order_body.get('line_item_discount_total') == '0.00'
        and create_order_body.get('total_tip_received') == '0.00'
        and create_order_body.get('customer_note') == ''
        and create_order_body.get('buyer_accepts_marketing') is False
        and create_order_body.get('refer_info')
        and price_info.get('taxes_included') is False
        and create_line.get('requires_shipping') is True
        and create_line.get('taxable') is False
    ):
        audit.ok('Shoplazza create order matches documented order field families')
    else:
        audit.bug(2, 'Shoplazza create order field families incomplete', f'payload={create_payload}')
    if (
        create_order_body.get('transactions', {}).get('id') == 'LOCAL-ORDER-1'
        and create_order_body.get('payment_line') == '手动标记支付'
        and create_order_body.get('payment_line_detail', {}).get('name') == '手动标记支付'
        and create_order_body.get('payment_line_detail', {}).get('channel') == 'markpay'
        and create_order_body.get('payment_line_detail', {}).get('method') == 'markpay'
        and create_order_body.get('config')
        and create_order_body.get('name') == '手动标记支付'
        and create_order_body.get('channel') == 'markpay'
        and create_order_body.get('method') == 'markpay'
        and 'transaction_list' not in create_order_body
    ):
        audit.ok('Shoplazza create order sends configured payment fields to all validation locations')
    else:
        audit.bug(2, 'Shoplazza create order payment fields invalid', f'payload={create_payload}')
    payment_success_calls = [(method, path, body) for method, path, body in api_calls if path == '/orders/spz-order-1/payment/success']
    first_payment_success_body = payment_success_calls[0][2] if payment_success_calls else {}
    paid_update_payload = next((body for method, path, body in api_calls if method == 'PUT' and path == '/orders/spz-order-1'), {})
    paid_update_body = paid_update_payload.get('order') or {}
    if (
        first_payment_success_body.get('gateway') == '手动标记支付'
        and first_payment_success_body.get('payment_line', {}).get('payment_method') == 'markpay'
        and first_payment_success_body.get('payment_line', {}).get('payment_channel') == 'markpay'
        and first_payment_success_body.get('payment_line', {}).get('transaction_no') == 'LOCAL-ORDER-1'
        and paid_update_body.get('financial_status') == 'paid'
        and paid_update_body.get('payment_status') == 'paid'
        and paid_update_body.get('payment_line_detail', {}).get('payment_method') == 'markpay'
        and paid_update_body.get('payment_line_detail', {}).get('payment_channel') == 'markpay'
        and paid_update_body.get('payment_line_detail', {}).get('transaction_no') == 'LOCAL-ORDER-1'
        and (paid_update_body.get('payment_lines') or [{}])[0].get('transaction_no') == 'LOCAL-ORDER-1'
        and (paid_update_body.get('transaction_list') or [{}])[0].get('status') == 'success'
    ):
        audit.ok('Shoplazza mark-paid verifies paid state and compensates waiting orders')
    else:
        audit.bug(2, 'Shoplazza mark-paid did not verify/compensate waiting order', f'calls={api_calls}')

    configured_calls = []

    def fake_new_version_api(branch, method, path, **kwargs):
        body = kwargs.get('json') or {}
        configured_calls.append((path, body))
        if path == '/orders':
            if 'order' not in body:
                raise ValueError('Shoplazza API returned HTTP 422: order field required')
            return {'order': {'id': 'spz-order-new'}}
        if method == 'GET' and path == '/orders/spz-order-new':
            return {'order': {'id': 'spz-order-new', 'financial_status': 'paid', 'payment_status': 'paid'}}
        return {'ok': True}

    with app.app_context():
        branch = Branch.query.filter_by(slug=BRANCH).first()
        old_version = branch.shoplazza_api_version
        branch.shoplazza_api_version = '2025-06'
        try:
            with patch.object(shoplazza_client, 'branch_api_ready', return_value=True), \
                    patch.object(shoplazza_client, '_api_request', side_effect=fake_new_version_api):
                spz_result = shoplazza_client.create_paid_order(branch, summary, paid_payload['order'], 'LOCAL-ORDER-2')
        finally:
            branch.shoplazza_api_version = old_version
            db.session.commit()
    create_call_count = sum(1 for path, _ in configured_calls if path == '/orders')
    used_wrapped_create = any(path == '/orders' and 'order' in body for path, body in configured_calls)
    configured_create_body = next((body.get('order') or {} for path, body in configured_calls if path == '/orders'), {})
    official_success_called = any(path == '/orders/spz-order-new/payment/success' for path, _ in configured_calls)
    if (
        spz_result.get('order_id') == 'spz-order-new'
        and create_call_count == 1
        and used_wrapped_create
        and official_success_called
        and configured_create_body.get('name') == '手动标记支付'
        and configured_create_body.get('channel') == 'markpay'
        and configured_create_body.get('method') == 'markpay'
    ):
        audit.ok('Shoplazza writeback uses only configured payment channel')
    else:
        audit.bug(2, 'Shoplazza writeback did not use configured channel strictly', f'result={spz_result} calls={configured_calls}')

    cod_config_rejected = False
    cod_runtime_rejected = False
    cod_candidates_filtered = False
    test_gateway_rejected = False
    with app.app_context():
        branch = Branch.query.filter_by(slug=BRANCH).first()
        try:
            shoplazza_client.parse_shoplazza_form({
                'shoplazza_payment_channel_name': 'Cash on Delivery',
                'shoplazza_payment_channel': 'cod',
                'shoplazza_payment_method': 'cod',
            })
        except ValueError as exc:
            cod_config_rejected = 'cannot be COD' in str(exc)
        try:
            shoplazza_client.parse_shoplazza_form({
                'shoplazza_payment_channel_name': '测试网关',
                'shoplazza_payment_channel': 'test_gateway',
                'shoplazza_payment_method': 'test_gateway',
            })
        except ValueError as exc:
            test_gateway_rejected = 'test gateway' in str(exc)
        old_channel_config = (
            branch.shoplazza_payment_channel_name,
            branch.shoplazza_payment_channel,
            branch.shoplazza_payment_method,
        )
        branch.shoplazza_payment_channel_name = 'Cash on Delivery'
        branch.shoplazza_payment_channel = 'cod'
        branch.shoplazza_payment_method = 'cod'
        db.session.commit()
        try:
            shoplazza_client._configured_payment_channel(branch)
        except ValueError as exc:
            cod_runtime_rejected = 'cannot be COD' in str(exc)
        branch.shoplazza_payment_channel_name, branch.shoplazza_payment_channel, branch.shoplazza_payment_method = old_channel_config
        db.session.commit()

        def fake_cod_channel_api(branch, method, path, **kwargs):
            if path == '/payment/channels':
                return {'payment_channels': [
                    {'name': 'Cash on Delivery', 'channel': 'cod', 'method': 'cod'},
                    {'name': '手动标记支付', 'channel': 'markpay', 'method': 'markpay'},
                ]}
            return {'ok': True}

        with patch.object(shoplazza_client, '_api_request', side_effect=fake_cod_channel_api):
            candidates = shoplazza_client._shoplazza_payment_channel_candidates(branch)
        cod_candidates_filtered = (
            any(item.get('channel') == 'markpay' for item in candidates)
            and not any(str(item.get('channel') or '').lower() == 'cod' for item in candidates)
            and not any('cash on delivery' in str(item.get('name') or '').lower() for item in candidates)
        )
    if cod_config_rejected and cod_runtime_rejected and cod_candidates_filtered and test_gateway_rejected:
        audit.ok('Shoplazza writeback rejects COD payment channel for paid orders')
    else:
        audit.bug(2, 'Shoplazza writeback still allows unsafe channel', f'cod_config={cod_config_rejected} cod_runtime={cod_runtime_rejected} candidates={cod_candidates_filtered} test={test_gateway_rejected}')

    missing_config_calls = []

    def fake_channel_api(branch, method, path, **kwargs):
        missing_config_calls.append((path, kwargs.get('json') or {}))
        if path == '/payment/channels':
            return {'payment_channels': [
                {'name': 'Credit Card', 'channel': 'credit_card', 'method': 'credit_card'},
                {'name': '手动标记支付', 'channel': 'markpay', 'method': 'markpay'},
            ]}
        return {'ok': True}

    with app.app_context():
        branch = Branch.query.filter_by(slug=BRANCH).first()
        branch.shoplazza_payment_channel_name = None
        branch.shoplazza_payment_channel = None
        branch.shoplazza_payment_method = None
        branch.shoplazza_payment_channels_snapshot = None
        db.session.commit()
        missing_error = ''
        with patch.object(shoplazza_client, 'branch_api_ready', return_value=True), \
                patch.object(shoplazza_client, '_api_request', side_effect=fake_channel_api):
            try:
                shoplazza_client.create_paid_order(branch, summary, paid_payload['order'], 'LOCAL-ORDER-CHANNEL')
            except ValueError as exc:
                missing_error = str(exc)
        snapshot = branch.shoplazza_payment_channels_snapshot or ''
    if (
        'payment channel is not configured' in missing_error
        and '/payment/channels' in missing_error
        and '手动标记支付' in snapshot
        and not any(path == '/orders' for path, _ in missing_config_calls)
    ):
        audit.ok('Shoplazza writeback stops and records channels when payment channel is unconfigured')
    else:
        audit.bug(2, 'Shoplazza writeback guessed channel without configuration', f'error={missing_error} snapshot={snapshot} calls={missing_config_calls}')

    script_tag_calls = []

    def fake_script_tag_api(branch, method, path, **kwargs):
        script_tag_calls.append((method, path))
        if path.startswith('/script_tags_new'):
            raise ValueError(f'Shoplazza API endpoint not found: {path}')
        if method == 'GET' and path.startswith('/script_tags'):
            return {'script_tags': [{'id': 'legacy-script-1', 'src': 'https://example.test/zf.js', 'event_type': shoplazza_client.SCRIPT_EVENT_TYPE}]}
        if method == 'DELETE' and path == '/script_tags/legacy-script-1':
            return {}
        raise ValueError(f'unexpected script tag call {method} {path}')

    with app.app_context():
        branch = Branch.query.filter_by(slug=BRANCH).first()
        with patch.object(shoplazza_client, '_api_request', side_effect=fake_script_tag_api):
            tags = shoplazza_client.list_script_tags(branch)
            shoplazza_client.delete_script_tag(branch, 'legacy-script-1')
    if (
        tags
        and tags[0].get('id') == 'legacy-script-1'
        and ('GET', f'/script_tags?event_type={shoplazza_client.SCRIPT_EVENT_TYPE}') in script_tag_calls
        and ('DELETE', '/script_tags/legacy-script-1') in script_tag_calls
    ):
        audit.ok('Shoplazza script tags fallback to legacy endpoints')
    else:
        audit.bug(2, 'Shoplazza script tag legacy fallback broken', f'tags={tags} calls={script_tag_calls}')

    script_verify_calls = []
    script_verify_state = {'created': False}

    def fake_script_verify_api(branch, method, path, **kwargs):
        script_verify_calls.append((method, path, kwargs.get('api_version'), kwargs.get('json') or {}))
        if method == 'POST' and path == '/script_tags':
            script_verify_state['created'] = True
            return {'data': {'script_tag': {'id': 'verify-script-1'}}}
        if method == 'GET' and path == '/script_tags/verify-script-1':
            return {'data': {'script_tag': {'id': 'verify-script-1', 'src': 'https://checkout.example.test/b/peptila/shoplazza-cart.js'}}}
        if method == 'GET' and path == f'/script_tags?event_type={shoplazza_client.SCRIPT_EVENT_TYPE}':
            return {'script_tags': []}
        if method == 'GET' and path in ('/script_tags', '/script_tags?limit=250'):
            return {'data': {'items': [{'script_tag': {
                'id': 'verify-script-1',
                'src': 'https://checkout.example.test/b/peptila/shoplazza-cart.js',
            }}]}} if script_verify_state['created'] else {'data': {'items': []}}
        raise ValueError(f'unexpected script verify call {method} {path}')

    with app.app_context():
        branch = Branch.query.filter_by(slug=BRANCH).first()
        old_script_id = branch.shoplazza_script_tag_id
        branch.shoplazza_script_tag_id = None
        db.session.commit()
        with patch.object(shoplazza_client, 'branch_api_ready', return_value=True), \
                patch.object(shoplazza_client, '_api_request', side_effect=fake_script_verify_api):
            bind_script_ok, bind_script_detail = shoplazza_client.bind_checkout_script(
                branch,
                'https://checkout.example.test/b/peptila/shoplazza-cart.js',
            )
            verify_script_ok, verify_script_detail = shoplazza_client.verify_checkout_integration(
                branch,
                'https://checkout.example.test/b/peptila/shoplazza-cart.js',
            )
        branch.shoplazza_script_tag_id = old_script_id
        db.session.commit()
    if (
        bind_script_ok is True
        and verify_script_ok is False
        and '主题验收失败' in verify_script_detail
        and ('GET', '/script_tags/verify-script-1', shoplazza_client.MANAGEMENT_API_VERSION, {}) in script_verify_calls
    ):
        audit.ok('Shoplazza Script Tag verification reads created id before filtered list')
    else:
        audit.bug(2, 'Shoplazza Script Tag verification can miss created script', f'bind={bind_script_ok}:{bind_script_detail} verify={verify_script_ok}:{verify_script_detail} calls={script_verify_calls}')

    strict_bind_calls = []

    def fake_strict_bind_api(branch, method, path, **kwargs):
        strict_bind_calls.append((method, path, kwargs.get('api_version')))
        if method == 'POST' and path == '/script_tags':
            return {'script_tag': {'id': 'strict-script-1'}}
        if path == f'/script_tags?event_type={shoplazza_client.SCRIPT_EVENT_TYPE}' or path == '/script_tags':
            return {'script_tags': []}
        if path == '/app-proxies':
            return {'app_proxies': []}
        if path == '/themes/default-theme':
            raise ValueError('Shoplazza API endpoint not found: /themes/default-theme')
        return {}

    with app.app_context():
        branch = Branch.query.filter_by(slug=BRANCH).first()
        old_status = branch.shoplazza_script_status
        branch.shoplazza_script_status = 'unbound'
        db.session.commit()
        with patch.object(shoplazza_client, 'branch_api_ready', return_value=True), \
                patch.object(shoplazza_client, '_api_request', side_effect=fake_strict_bind_api):
            ok, detail = shoplazza_client.bind_checkout_integration(
                branch,
                'https://checkout.example.test/b/peptila/shoplazza-cart.js',
                'https://checkout.example.test/b/peptila/checkout-start',
            )
        status_after = branch.shoplazza_script_status
        branch.shoplazza_script_status = old_status
        db.session.commit()
    if (
        ok is False
        and status_after == 'unbound'
        and '绑定失败' in detail
        and ('POST', '/script_tags', shoplazza_client.MANAGEMENT_API_VERSION) in strict_bind_calls
        and ('GET', '/themes/default-theme', shoplazza_client.MANAGEMENT_API_VERSION) in strict_bind_calls
    ):
        audit.ok('Shoplazza binding is all-or-nothing and uses 2025-06 management endpoints')
    else:
        audit.bug(2, 'Shoplazza binding can leave half-bound state or wrong API version', f'ok={ok} detail={detail} status={status_after} calls={strict_bind_calls}')

    manual_theme_calls = []
    manual_theme_state = {'script': False, 'guard': False, 'bridge': False, 'proxy': False}

    def fake_manual_theme_bind_api(branch, method, path, **kwargs):
        manual_theme_calls.append((method, path, kwargs.get('api_version'), kwargs.get('json') or {}))
        if method == 'POST' and path == '/script_tags':
            manual_theme_state['script'] = True
            return {'script_tag': {'id': 'manual-theme-script'}}
        if path == f'/script_tags?event_type={shoplazza_client.SCRIPT_EVENT_TYPE}' or path == '/script_tags':
            return {'script_tags': [{'id': 'manual-theme-script', 'src': 'https://checkout.example.test/b/peptila/shoplazza-cart.js', 'event_type': shoplazza_client.SCRIPT_EVENT_TYPE}]} if manual_theme_state['script'] else {'script_tags': []}
        if path == '/themes/default-theme':
            raise AssertionError('manual theme id should skip default-theme lookup')
        if path == '/themes/theme-manual-1/doctree':
            return {'doctree': {'children': [{'type': 'layout', 'location': 'layout/theme.liquid'}]}}
        if path.startswith('/themes/theme-manual-1/doc'):
            if method == 'GET':
                if 'type=snippets' in path:
                    if 'zf-checkout-guard.liquid' in path and manual_theme_state['guard']:
                        return {'doc': {'content': "{% comment %} zf-headless-checkout guard {% endcomment %}\n<script>window.__zfShoplazzaGuard_peptila=1;</script>"}}
                    if 'zf-checkout-bridge.liquid' in path and manual_theme_state['bridge']:
                        return {'doc': {'content': "{% comment %} zf-headless-checkout bridge {% endcomment %}\n<script defer src=\"https://checkout.example.test/b/peptila/shoplazza-cart.js\"></script>"}}
                    raise ValueError('Shoplazza API endpoint not found: existing snippet precheck failed')
                return {'doc': {'body': "<html><head>{% render 'zf-checkout-guard' %}</head><body>{% render 'zf-checkout-bridge' %}</body></html>"}}
            if method == 'POST':
                raise ValueError("Shoplazza API returned HTTP 500: {'code': 'ServerError', 'message': '文件已存在\\n '}")
            body = (((kwargs.get('json') or {}).get('doc') or {}).get('content') or '')
            if 'zf-headless-checkout guard' in body:
                manual_theme_state['guard'] = True
            if 'zf-headless-checkout bridge' in body:
                manual_theme_state['bridge'] = True
            return {'doc': {'ok': True}}
        if path == '/themes/theme-manual-1/publish':
            return {}
        if method == 'POST' and path == '/app-proxies':
            manual_theme_state['proxy'] = True
            return {'app_proxy': {'id': 'manual-proxy'}}
        if path == '/app-proxies':
            return {'app_proxies': [{'id': 'manual-proxy', 'real_path': 'zf-checkout', 'proxy_url': 'https://checkout.example.test/api/v1/shoplazza/app-proxy/peptila/go'}]} if manual_theme_state['proxy'] else {'app_proxies': []}
        raise ValueError(f'unexpected manual theme bind call {method} {path}')

    with app.app_context():
        branch = Branch.query.filter_by(slug=BRANCH).first()
        old_theme_id = branch.shoplazza_theme_id
        old_status = branch.shoplazza_script_status
        old_proxy = branch.shoplazza_app_proxy_id
        branch.shoplazza_theme_id = 'theme-manual-1'
        branch.shoplazza_script_status = 'unbound'
        branch.shoplazza_app_proxy_id = None
        db.session.commit()
        with patch.object(shoplazza_client, 'branch_api_ready', return_value=True), \
                patch.object(shoplazza_client, '_api_request', side_effect=fake_manual_theme_bind_api):
            manual_ok, manual_detail = shoplazza_client.bind_checkout_integration(
                branch,
                'https://checkout.example.test/b/peptila/shoplazza-cart.js',
                'https://checkout.example.test/b/peptila/checkout-start',
            )
        manual_status = branch.shoplazza_script_status
        manual_proxy = branch.shoplazza_app_proxy_id
        branch.shoplazza_theme_id = old_theme_id
        branch.shoplazza_script_status = old_status
        branch.shoplazza_app_proxy_id = old_proxy
        db.session.commit()
    if (
        manual_ok is True
        and manual_status == 'bound'
        and manual_proxy == 'manual-proxy'
        and not any(path == '/themes/default-theme' for _, path, _, _ in manual_theme_calls)
        and any(path.startswith('/themes/theme-manual-1/doc') for _, path, _, _ in manual_theme_calls)
        and any(method == 'POST' and path == '/themes/theme-manual-1/doc' for method, path, _, _ in manual_theme_calls)
        and any(method == 'PATCH' and path == '/themes/theme-manual-1/doc' for method, path, _, _ in manual_theme_calls)
    ):
        audit.ok('Shoplazza binding uses manual theme id and upserts existing snippets')
    else:
        audit.bug(2, 'Shoplazza binding ignored manual theme id', f'ok={manual_ok} detail={manual_detail} status={manual_status} proxy={manual_proxy} calls={manual_theme_calls}')

    grouped_doctree_calls = []

    def fake_grouped_doctree_api(branch, method, path, **kwargs):
        grouped_doctree_calls.append((method, path, kwargs.get('api_version')))
        if path == '/themes/grouped-theme/doctree':
            return {'code': 'Success', 'data': {'layouts': [
                {'id': 'layout-doc-id', 'location': 'theme.liquid'},
            ], 'templates': [
                {'id': 'template-cart-id', 'location': 'cart.liquid'},
            ]}}
        raise ValueError(f'unexpected grouped doctree call {method} {path}')

    with app.app_context():
        branch = Branch.query.filter_by(slug=BRANCH).first()
        with patch.object(shoplazza_client, '_api_request', side_effect=fake_grouped_doctree_api):
            grouped_targets = shoplazza_client._theme_doc_targets_from_doctree(branch, 'grouped-theme')
    if grouped_targets and grouped_targets[0] == ('layout', 'theme.liquid'):
        audit.ok('Shoplazza doctree grouped layouts are parsed as layout targets')
    else:
        audit.bug(2, 'Shoplazza doctree grouped layouts not parsed', f'targets={grouped_targets} calls={grouped_doctree_calls}')

    bad_theme_calls = []

    def fake_bad_theme_source_api(branch, method, path, **kwargs):
        bad_theme_calls.append((method, path, kwargs.get('api_version'), kwargs.get('json') or {}))
        if path == '/themes/bad-theme/doctree':
            return {'code': 'Success', 'data': {'layouts': [{'location': 'theme.liquid'}]}}
        if path.startswith('/themes/bad-theme/doc'):
            if method == 'GET':
                if 'type=snippets' in path:
                    raise ValueError('snippet not found')
                return {'code': 'Success', 'data': {'doc': {'location': 'theme.liquid'}}}
            return {'doc': {'ok': True}}
        raise ValueError(f'unexpected bad theme source call {method} {path}')

    with app.app_context():
        branch = Branch.query.filter_by(slug=BRANCH).first()
        old_theme_id = branch.shoplazza_theme_id
        branch.shoplazza_theme_id = 'bad-theme'
        db.session.commit()
        with patch.object(shoplazza_client, 'branch_api_ready', return_value=True), \
                patch.object(shoplazza_client, '_api_request', side_effect=fake_bad_theme_source_api):
            bad_theme_ok, bad_theme_detail = shoplazza_client.patch_theme_checkout_bridge(
                branch,
                'https://checkout.example.test/b/peptila/shoplazza-cart.js',
                'https://checkout.example.test/b/peptila/checkout-start',
            )
        branch.shoplazza_theme_id = old_theme_id
        db.session.commit()
    if (
        bad_theme_ok is False
        and (
            '未能写入任何主题 layout' in bad_theme_detail
            or '原生 checkout 页未覆盖 guard/bridge' in bad_theme_detail
        )
        and not any(
            method == 'PATCH'
            and path == '/themes/bad-theme/doc'
            and ((payload.get('doc') or {}).get('type') == 'layout')
            for method, path, _, payload in bad_theme_calls
        )
    ):
        audit.ok('Shoplazza theme writer refuses Success wrapper as layout source')
    else:
        audit.bug(1, 'Shoplazza theme writer can corrupt layout with API status text', f'ok={bad_theme_ok} detail={bad_theme_detail} calls={bad_theme_calls}')

    backup_restore_calls = []
    backup_restore_state = {
        'layout': '<html><head></head><body></body></html>',
        'guard': '',
        'bridge': '',
    }

    def fake_backup_restore_api(branch, method, path, **kwargs):
        backup_restore_calls.append((method, path, kwargs.get('api_version'), kwargs.get('json') or {}))
        if path == '/themes/backup-theme/doctree':
            return {'data': {'layouts': [{'location': 'theme.liquid'}]}}
        if path.startswith('/themes/backup-theme/doc'):
            if method == 'GET':
                if 'type=snippets' in path:
                    if 'zf-checkout-guard.liquid' in path:
                        if backup_restore_state['guard']:
                            return {'doc': {'content': backup_restore_state['guard']}}
                        raise ValueError('guard missing')
                    if 'zf-checkout-bridge.liquid' in path:
                        if backup_restore_state['bridge']:
                            return {'doc': {'content': backup_restore_state['bridge']}}
                        raise ValueError('bridge missing')
                return {'doc': {'content': backup_restore_state['layout']}}
            doc = (kwargs.get('json') or {}).get('doc') or {}
            if doc.get('type') == 'layout':
                backup_restore_state['layout'] = doc.get('content') or ''
            elif doc.get('location') == shoplazza_client.THEME_GUARD_SNIPPET:
                backup_restore_state['guard'] = doc.get('content') or ''
            elif doc.get('location') == shoplazza_client.THEME_BRIDGE_SNIPPET:
                backup_restore_state['bridge'] = doc.get('content') or ''
            return {'doc': {'ok': True}}
        if path == '/themes/backup-theme/publish':
            return {}
        raise ValueError(f'unexpected backup restore call {method} {path}')

    with app.app_context():
        branch = Branch.query.filter_by(slug=BRANCH).first()
        old_theme_id = branch.shoplazza_theme_id
        old_backup = getattr(branch, 'shoplazza_theme_backup_json', None)
        branch.shoplazza_theme_id = 'backup-theme'
        branch.shoplazza_theme_backup_json = None
        db.session.commit()
        with patch.object(shoplazza_client, 'branch_api_ready', return_value=True), \
                patch.object(shoplazza_client, '_api_request', side_effect=fake_backup_restore_api):
            backup_patch_ok, backup_patch_detail = shoplazza_client.patch_theme_checkout_bridge(
                branch,
                'https://checkout.example.test/b/peptila/shoplazza-cart.js',
                'https://checkout.example.test/b/peptila/checkout-start',
            )
            backup_after_patch = backup_restore_state['layout']
            restore_ok, restore_detail = shoplazza_client.unpatch_theme_checkout_bridge(branch)
        backup_after_restore = backup_restore_state['layout']
        branch.shoplazza_theme_id = old_theme_id
        branch.shoplazza_theme_backup_json = old_backup
        db.session.commit()
    if (
        backup_patch_ok is True
        and restore_ok is True
        and shoplazza_client.THEME_BRIDGE_RENDER in backup_after_patch
        and backup_after_restore == '<html><head></head><body></body></html>'
        and '备份恢复' in restore_detail
    ):
        audit.ok('Shoplazza theme rollback restores exact local backup')
    else:
        audit.bug(1, 'Shoplazza theme rollback did not restore exact backup', f'patch={backup_patch_ok}:{backup_patch_detail} restore={restore_ok}:{restore_detail} after_patch={backup_after_patch} after_restore={backup_after_restore} calls={backup_restore_calls}')

    main_theme_calls = []
    main_theme_state = {
        'script': False,
        'guard': False,
        'bridge': False,
        'proxy': False,
        'layouts': {},
    }

    def fake_main_theme_api(branch, method, path, **kwargs):
        main_theme_calls.append((method, path, kwargs.get('api_version'), kwargs.get('json') or {}))
        if method == 'POST' and path == '/script_tags':
            main_theme_state['script'] = True
            return {'script_tag': {'id': 'main-theme-script'}}
        if path == f'/script_tags?event_type={shoplazza_client.SCRIPT_EVENT_TYPE}' or path == '/script_tags':
            return {'script_tags': [{'id': 'main-theme-script', 'src': 'https://checkout.example.test/b/peptila/shoplazza-cart.js', 'event_type': shoplazza_client.SCRIPT_EVENT_TYPE}]} if main_theme_state['script'] else {'script_tags': []}
        if path == '/themes':
            return {'themes': [
                {'id': 'draft-empty-theme', 'role': 'unpublished', 'status': 'draft'},
                {'id': 'published-main-theme', 'role': 'main', 'status': 'published'},
            ]}
        if path == '/themes/default-theme':
            raise AssertionError('theme list main should be used before default-theme lookup')
        if path == '/themes/published-main-theme/doctree':
            return {'doctree': {'children': [{'type': 'layout', 'location': 'layout/theme.liquid'}]}}
        if path.startswith('/themes/published-main-theme/doc'):
            if method == 'GET':
                if 'type=snippets' in path:
                    if 'zf-checkout-guard.liquid' in path and main_theme_state['guard']:
                        return {'doc': {'content': "{% comment %} zf-headless-checkout guard {% endcomment %}\n<script>window.__zfShoplazzaGuard_peptila=1;</script>"}}
                    if 'zf-checkout-bridge.liquid' in path and main_theme_state['bridge']:
                        return {'doc': {'content': "{% comment %} zf-headless-checkout bridge {% endcomment %}\n<script defer src=\"https://checkout.example.test/b/peptila/shoplazza-cart.js\"></script>"}}
                    raise ValueError('snippet does not exist')
                location = unquote(path.split('location=', 1)[1].split('&', 1)[0]) if 'location=' in path else 'theme.liquid'
                if not location.startswith('layout/'):
                    return {'data': {'doc': {'content': ''}}}
                return {'data': {'doc': {'content': main_theme_state['layouts'].get(location, '<html><head></head><body></body></html>')}}}
            doc = (kwargs.get('json') or {}).get('doc') or {}
            body = doc.get('content') or ''
            if 'zf-headless-checkout guard' in body:
                main_theme_state['guard'] = True
            if 'zf-headless-checkout bridge' in body:
                main_theme_state['bridge'] = True
            if doc.get('type') == 'layout':
                main_theme_state['layouts'][doc.get('location') or 'theme.liquid'] = body
            return {'doc': {'ok': True}}
        if path == '/themes/published-main-theme/publish':
            return {}
        if method == 'POST' and path == '/app-proxies':
            main_theme_state['proxy'] = True
            return {'app_proxy': {'id': 'main-theme-proxy'}}
        if path == '/app-proxies':
            return {'app_proxies': [{'id': 'main-theme-proxy', 'real_path': 'zf-checkout', 'proxy_url': 'https://checkout.example.test/api/v1/shoplazza/app-proxy/peptila/go'}]} if main_theme_state['proxy'] else {'app_proxies': []}
        raise ValueError(f'unexpected main theme call {method} {path}')

    with app.app_context():
        branch = Branch.query.filter_by(slug=BRANCH).first()
        old_theme_id = branch.shoplazza_theme_id
        old_status = branch.shoplazza_script_status
        old_proxy = branch.shoplazza_app_proxy_id
        branch.shoplazza_theme_id = None
        branch.shoplazza_script_status = 'unbound'
        branch.shoplazza_app_proxy_id = None
        db.session.commit()
        with patch.object(shoplazza_client, 'branch_api_ready', return_value=True), \
                patch.object(shoplazza_client, '_api_request', side_effect=fake_main_theme_api):
            main_ok, main_detail = shoplazza_client.bind_checkout_integration(
                branch,
                'https://checkout.example.test/b/peptila/shoplazza-cart.js',
                'https://checkout.example.test/b/peptila/checkout-start',
            )
        selected_theme = branch.shoplazza_theme_id
        branch.shoplazza_theme_id = old_theme_id
        branch.shoplazza_script_status = old_status
        branch.shoplazza_app_proxy_id = old_proxy
        db.session.commit()
    if (
        main_ok is True
        and selected_theme == 'published-main-theme'
        and any(path == '/themes' for _, path, _, _ in main_theme_calls)
        and not any(path == '/themes/default-theme' for _, path, _, _ in main_theme_calls)
        and any(path.startswith('/themes/published-main-theme/doc') for _, path, _, _ in main_theme_calls)
        and any(
            method == 'PATCH'
            and path == '/themes/published-main-theme/doc'
            and ((payload.get('doc') or {}).get('location') == 'layout/theme.liquid')
            for method, path, _, payload in main_theme_calls
        )
    ):
        audit.ok('Shoplazza binding selects published main theme from theme list')
    else:
        audit.bug(2, 'Shoplazza binding did not select published main theme', f'ok={main_ok} detail={main_detail} selected={selected_theme} calls={main_theme_calls}')

    app_proxy_conflict_calls = []
    app_proxy_conflict_state = {'expose_existing': False, 'deleted': False}

    def fake_app_proxy_conflict_api(branch, method, path, **kwargs):
        app_proxy_conflict_calls.append((method, path, kwargs.get('api_version'), kwargs.get('json') or {}))
        if path.startswith('/app-proxies') and method == 'GET':
            if app_proxy_conflict_state['expose_existing'] and not app_proxy_conflict_state['deleted']:
                return {'data': {'items': [{'app_proxy': {
                    'id': 'stale-proxy',
                    'real_path': 'apps/zf-checkout',
                    'proxy_url': 'https://old.example.test/proxy',
                }}]}}
            return {'data': {'items': []}}
        if method == 'POST' and path == '/app-proxies':
            if not app_proxy_conflict_state['expose_existing']:
                app_proxy_conflict_state['expose_existing'] = True
                raise ValueError("Shoplazza API returned HTTP 422: {'errors': ['real path has existed']}")
            if app_proxy_conflict_state['deleted']:
                return {'app_proxy': {'id': 'fresh-proxy'}}
            raise ValueError("Shoplazza API returned HTTP 422: {'errors': ['real path has existed']}")
        if method == 'DELETE' and path == '/app-proxies/stale-proxy':
            app_proxy_conflict_state['deleted'] = True
            return {}
        raise ValueError(f'unexpected app proxy conflict call {method} {path}')

    with app.app_context():
        branch = Branch.query.filter_by(slug=BRANCH).first()
        old_proxy = branch.shoplazza_app_proxy_id
        branch.shoplazza_app_proxy_id = None
        db.session.commit()
        with patch.object(shoplazza_client, 'branch_api_ready', return_value=True), \
                patch.object(shoplazza_client, '_api_request', side_effect=fake_app_proxy_conflict_api):
            proxy_conflict_ok, proxy_conflict_detail = shoplazza_client.bind_app_proxy(
                branch,
                'https://checkout.example.test/api/v1/shoplazza/app-proxy/peptila/go',
            )
        proxy_conflict_id = branch.shoplazza_app_proxy_id
        branch.shoplazza_app_proxy_id = old_proxy
        db.session.commit()
    if (
        proxy_conflict_ok is True
        and proxy_conflict_id == 'fresh-proxy'
        and ('DELETE', '/app-proxies/stale-proxy', shoplazza_client.MANAGEMENT_API_VERSION, {}) in app_proxy_conflict_calls
        and any(
            method == 'POST'
            and path == '/app-proxies'
            and (payload or {}).get('change_origin') is True
            for method, path, _, payload in app_proxy_conflict_calls
        )
    ):
        audit.ok('Shoplazza App Proxy real_path conflict is cleaned and rebound')
    else:
        audit.bug(2, 'Shoplazza App Proxy real_path conflict not handled', f'ok={proxy_conflict_ok} detail={proxy_conflict_detail} id={proxy_conflict_id} calls={app_proxy_conflict_calls}')

    hidden_proxy_calls = []

    def fake_hidden_app_proxy_api(branch, method, path, **kwargs):
        hidden_proxy_calls.append((method, path, kwargs.get('api_version'), kwargs.get('json') or {}))
        if path.startswith('/app-proxies') and method == 'GET':
            return {'data': {'items': []}}
        if method == 'POST' and path == '/app-proxies':
            payload = kwargs.get('json') or {}
            real_path = (payload.get('real_path') or '')
            if real_path == 'zf-checkout':
                raise ValueError("Shoplazza API returned HTTP 422: {'errors': ['real path has existed']}")
            if real_path == 'zf-checkout-peptila':
                return {'app_proxy': {'id': 'fallback-proxy'}}
        raise ValueError(f'unexpected hidden app proxy call {method} {path}')

    with app.app_context():
        branch = Branch.query.filter_by(slug=BRANCH).first()
        old_proxy = branch.shoplazza_app_proxy_id
        old_path = getattr(branch, 'shoplazza_app_proxy_path', None)
        branch.shoplazza_app_proxy_id = None
        branch.shoplazza_app_proxy_path = None
        db.session.commit()
        with patch.object(shoplazza_client, 'branch_api_ready', return_value=True), \
                patch.object(shoplazza_client, '_api_request', side_effect=fake_hidden_app_proxy_api):
            hidden_proxy_ok, hidden_proxy_detail = shoplazza_client.bind_app_proxy(
                branch,
                'https://checkout.example.test/api/v1/shoplazza/app-proxy/peptila/go',
            )
        hidden_proxy_id = branch.shoplazza_app_proxy_id
        hidden_proxy_path = branch.shoplazza_app_proxy_path
        branch.shoplazza_app_proxy_id = old_proxy
        branch.shoplazza_app_proxy_path = old_path
        db.session.commit()
    if (
        hidden_proxy_ok is True
        and hidden_proxy_id == 'fallback-proxy'
        and hidden_proxy_path == 'zf-checkout-peptila'
        and any(
            method == 'POST'
            and path == '/app-proxies'
            and ((payload or {}).get('real_path') == 'zf-checkout-peptila')
            and ((payload or {}).get('change_origin') is True)
            for method, path, _, payload in hidden_proxy_calls
        )
    ):
        audit.ok('Shoplazza App Proxy hidden real_path conflict falls back to branch path')
    else:
        audit.bug(2, 'Shoplazza App Proxy hidden conflict fallback failed', f'ok={hidden_proxy_ok} detail={hidden_proxy_detail} id={hidden_proxy_id} path={hidden_proxy_path} calls={hidden_proxy_calls}')

    proxy_verify_calls = []
    proxy_verify_state = {'script': True, 'guard': True, 'bridge': True}

    def fake_proxy_verify_api(branch, method, path, **kwargs):
        proxy_verify_calls.append((method, path, kwargs.get('api_version'), kwargs.get('json') or {}))
        if method == 'GET' and path == '/script_tags/proxy-verify-script':
            return {'script_tag': {'id': 'proxy-verify-script', 'src': 'https://checkout.example.test/b/peptila/shoplazza-cart.js'}}
        if method == 'GET' and path.startswith('/script_tags'):
            return {'script_tags': []}
        if path == '/themes/theme-manual-1/doctree':
            return {'data': {'layouts': [{'location': 'theme.liquid'}]}}
        if path.startswith('/themes/theme-manual-1/doc'):
            if 'type=snippets' in path:
                if 'zf-checkout-guard.liquid' in path:
                    return {'doc': {'content': "{% comment %} zf-headless-checkout guard {% endcomment %}\n<script>window.__zfShoplazzaGuard_peptila=1;</script>"}}
                if 'zf-checkout-bridge.liquid' in path:
                    return {'doc': {'content': "{% comment %} zf-headless-checkout bridge {% endcomment %}\n<script defer src=\"https://checkout.example.test/b/peptila/shoplazza-cart.js\"></script>"}}
            return {'doc': {'content': "<html><head>{% render 'zf-checkout-guard' %}</head><body>{% render 'zf-checkout-bridge' %}</body></html>"}}
        if method == 'GET' and path == '/app-proxies/fallback-proxy':
            return {'app_proxy': {
                'id': 'fallback-proxy',
                'real_path': 'zf-checkout-peptila',
                'proxy_url': 'https://checkout.example.test/api/v1/shoplazza/app-proxy/peptila/go',
            }}
        if method == 'GET' and path.startswith('/app-proxies'):
            return {'app_proxies': []}
        raise ValueError(f'unexpected proxy verify call {method} {path}')

    with app.app_context():
        branch = Branch.query.filter_by(slug=BRANCH).first()
        old_theme_id = branch.shoplazza_theme_id
        old_script_id = branch.shoplazza_script_tag_id
        old_proxy = branch.shoplazza_app_proxy_id
        old_path = getattr(branch, 'shoplazza_app_proxy_path', None)
        branch.shoplazza_theme_id = 'theme-manual-1'
        branch.shoplazza_script_tag_id = 'proxy-verify-script'
        branch.shoplazza_app_proxy_id = 'fallback-proxy'
        branch.shoplazza_app_proxy_path = 'zf-checkout-peptila'
        db.session.commit()
        with patch.object(shoplazza_client, 'branch_api_ready', return_value=True), \
                patch.object(shoplazza_client, '_api_request', side_effect=fake_proxy_verify_api):
            proxy_verify_ok, proxy_verify_detail = shoplazza_client.verify_checkout_integration(
                branch,
                'https://checkout.example.test/b/peptila/shoplazza-cart.js',
            )
        branch.shoplazza_theme_id = old_theme_id
        branch.shoplazza_script_tag_id = old_script_id
        branch.shoplazza_app_proxy_id = old_proxy
        branch.shoplazza_app_proxy_path = old_path
        db.session.commit()
    if (
        proxy_verify_ok is True
        and ('GET', '/app-proxies/fallback-proxy', shoplazza_client.MANAGEMENT_API_VERSION, {}) in proxy_verify_calls
    ):
        audit.ok('Shoplazza App Proxy verification accepts fallback path by id')
    else:
        audit.bug(2, 'Shoplazza App Proxy verification rejects fallback path', f'ok={proxy_verify_ok} detail={proxy_verify_detail} calls={proxy_verify_calls}')

    verify_fail_calls = []
    verify_fail_state = {'script': False, 'guard': False, 'bridge': False}

    def fake_verify_fail_bind_api(branch, method, path, **kwargs):
        verify_fail_calls.append((method, path, kwargs.get('api_version'), kwargs.get('json') or {}))
        if method == 'POST' and path == '/script_tags':
            verify_fail_state['script'] = True
            return {'script_tag': {'id': 'verify-fail-script'}}
        if path == f'/script_tags?event_type={shoplazza_client.SCRIPT_EVENT_TYPE}' or path == '/script_tags':
            return {'script_tags': [{'id': 'verify-fail-script', 'src': 'https://checkout.example.test/b/peptila/shoplazza-cart.js', 'event_type': shoplazza_client.SCRIPT_EVENT_TYPE}]} if verify_fail_state['script'] else {'script_tags': []}
        if path.startswith('/themes/theme-manual-1/doc'):
            if method == 'GET':
                if 'type=snippets' in path:
                    if 'zf-checkout-guard.liquid' in path and verify_fail_state['guard']:
                        return {'doc': {'content': "{% comment %} zf-headless-checkout guard {% endcomment %}\n<script>window.__zfShoplazzaGuard_peptila=1;</script>"}}
                    if 'zf-checkout-bridge.liquid' in path and verify_fail_state['bridge']:
                        return {'doc': {'content': "{% comment %} zf-headless-checkout bridge {% endcomment %}\n<script defer src=\"https://checkout.example.test/b/peptila/shoplazza-cart.js\"></script>"}}
                    return {'doc': {'content': ''}}
                return {'doc': {'content': "<html><head>{% render 'zf-checkout-guard' %}</head><body>{% render 'zf-checkout-bridge' %}</body></html>"}}
            body = (((kwargs.get('json') or {}).get('doc') or {}).get('content') or '')
            if 'zf-headless-checkout guard' in body:
                verify_fail_state['guard'] = True
            if 'zf-headless-checkout bridge' in body:
                verify_fail_state['bridge'] = True
            return {'doc': {'ok': True}}
        if path == '/themes/theme-manual-1/publish':
            return {}
        if method == 'POST' and path == '/app-proxies':
            return {'app_proxy': {'id': 'missing-proxy-after-create'}}
        if path == '/app-proxies':
            return {'app_proxies': []}
        if method == 'DELETE' and (path.startswith('/script_tags/') or path.startswith('/app-proxies/')):
            return {}
        return {}

    with app.app_context():
        branch = Branch.query.filter_by(slug=BRANCH).first()
        old_theme_id = branch.shoplazza_theme_id
        old_status = branch.shoplazza_script_status
        old_proxy = branch.shoplazza_app_proxy_id
        branch.shoplazza_theme_id = 'theme-manual-1'
        branch.shoplazza_script_status = 'unbound'
        branch.shoplazza_app_proxy_id = None
        db.session.commit()
        with patch.object(shoplazza_client, 'branch_api_ready', return_value=True), \
                patch.object(shoplazza_client, '_api_request', side_effect=fake_verify_fail_bind_api):
            verify_fail_ok, verify_fail_detail = shoplazza_client.bind_checkout_integration(
                branch,
                'https://checkout.example.test/b/peptila/shoplazza-cart.js',
                'https://checkout.example.test/b/peptila/checkout-start',
            )
        verify_fail_status = branch.shoplazza_script_status
        branch.shoplazza_theme_id = old_theme_id
        branch.shoplazza_script_status = old_status
        branch.shoplazza_app_proxy_id = old_proxy
        db.session.commit()
    if (
        verify_fail_ok is False
        and verify_fail_status == 'unbound'
        and '验收未通过' in verify_fail_detail
        and 'App Proxy 验收失败' in verify_fail_detail
    ):
        audit.ok('Shoplazza binding verifies read-back state and rolls back if verification fails')
    else:
        audit.bug(2, 'Shoplazza binding accepted unverified integration', f'ok={verify_fail_ok} detail={verify_fail_detail} status={verify_fail_status} calls={verify_fail_calls}')

    manual_unbind_calls = []

    def fake_manual_theme_unbind_api(branch, method, path, **kwargs):
        manual_unbind_calls.append((method, path, kwargs.get('api_version'), kwargs.get('json') or {}))
        if path == '/themes/default-theme':
            raise AssertionError('manual theme id should skip default-theme lookup during unbind')
        if path.startswith('/themes/theme-manual-1/doc'):
            if method == 'GET':
                return {'doc': {'content': "{% render 'zf-checkout-guard' %}\n{% render 'zf-checkout-bridge' %}\n"}}
            return {'doc': {'ok': True}}
        if path == f'/script_tags?event_type={shoplazza_client.SCRIPT_EVENT_TYPE}' or path == '/script_tags':
            return {'script_tags': [{'id': 'manual-script', 'event_type': shoplazza_client.SCRIPT_EVENT_TYPE}]}
        if method == 'DELETE' and path == '/script_tags/manual-script':
            return {}
        if path == '/app-proxies':
            return {'app_proxies': [{'id': 'manual-proxy', 'real_path': 'zf-checkout'}]}
        if method == 'DELETE' and path == '/app-proxies/manual-proxy':
            return {}
        return {}

    with app.app_context():
        branch = Branch.query.filter_by(slug=BRANCH).first()
        old_theme_id = branch.shoplazza_theme_id
        old_status = branch.shoplazza_script_status
        old_script_id = branch.shoplazza_script_tag_id
        old_proxy = branch.shoplazza_app_proxy_id
        branch.shoplazza_theme_id = 'theme-manual-1'
        branch.shoplazza_script_status = 'bound'
        branch.shoplazza_script_tag_id = 'manual-script'
        branch.shoplazza_app_proxy_id = 'manual-proxy'
        db.session.commit()
        with patch.object(shoplazza_client, 'branch_api_ready', return_value=True), \
                patch.object(shoplazza_client, '_api_request', side_effect=fake_manual_theme_unbind_api):
            unbind_ok, unbind_detail = shoplazza_client.unbind_checkout_script(branch)
        unbind_status = branch.shoplazza_script_status
        branch.shoplazza_theme_id = old_theme_id
        branch.shoplazza_script_status = old_status
        branch.shoplazza_script_tag_id = old_script_id
        branch.shoplazza_app_proxy_id = old_proxy
        db.session.commit()
    if (
        unbind_ok is True
        and unbind_status == 'unbound'
        and not any(path == '/themes/default-theme' for _, path, _, _ in manual_unbind_calls)
        and any(method == 'PATCH' and path == '/themes/theme-manual-1/doc' for method, path, _, _ in manual_unbind_calls)
    ):
        audit.ok('Shoplazza unbind uses manually configured theme id for theme cleanup')
    else:
        audit.bug(2, 'Shoplazza unbind ignored manual theme id', f'ok={unbind_ok} detail={unbind_detail} status={unbind_status} calls={manual_unbind_calls}')

    cleanup(tokens)


def round3(audit: Audit, client):
    """Generated storefront script static audit."""
    print('\n=== ROUND 3: Storefront script static + normalization audit ===')
    js = client.get(f'/b/{BRANCH}/shoplazza-cart.js').get_data(as_text=True)
    cart_code = client.get(f'/b/{BRANCH}/shoplazza-custom-code.txt').get_data(as_text=True)
    pdp_code = client.get(f'/b/{BRANCH}/shoplazza-custom-code-pdp.txt').get_data(as_text=True)
    with open('static/js/checkout.js', 'r', encoding='utf-8') as fh:
        checkout_js = fh.read()
    with open('shoplazza_monitor.py', 'r', encoding='utf-8') as fh:
        monitor_js = fh.read()
    with open('app.py', 'r', encoding='utf-8') as fh:
        app_py = fh.read()
    with open('admin.py', 'r', encoding='utf-8') as fh:
        admin_py = fh.read()
    with open('models.py', 'r', encoding='utf-8') as fh:
        models_py = fh.read()
    with open('payment_providers.py', 'r', encoding='utf-8') as fh:
        payment_providers_py = fh.read()
    with open('checkout.html', 'r', encoding='utf-8') as fh:
        checkout_html = fh.read()
    with open('templates/branch_admin/dashboard.html', 'r', encoding='utf-8') as fh:
        branch_dashboard = fh.read()
    with open('templates/admin/dashboard.html', 'r', encoding='utf-8') as fh:
        admin_dashboard = fh.read()

    checks = {
        'checkout reads official cart before strict empty fallback': 'return readOfficialCartApi().then(function (items)' in js and 'cart_strict_empty' in js and 'return readGlobalCart().then(function (fallbackItems)' not in js,
        'checkout preserves full store return url': 'function storeReturnUrl()' in js and 'return_url: storeReturnUrl()' in js and 'window.location.origin' not in js.split('return_url: storeReturnUrl()')[0][-120:],
        'checkout remembers last non-checkout return url': 'RETURN_URL_STORAGE_KEY' in js and 'storedStoreReturnUrl() || window.location.origin' in js,
        'no item.id as variant fallback': "pick(item, 'id')" not in js,
        'bootstrap official first': 'readOfficialCartApi().then(function (items)' in js,
        'clear syncs empty cart': "syncCartSession([], 'network_clear', 'replace');" in js,
        'buy now disables cart session': 'useCartSession: false' in js,
        'pointerdown owns checkout before theme handlers': "document.addEventListener('pointerdown'" in js and 'handleCheckout(e, target);' in js,
        'legacy mouse owns checkout before theme handlers': "document.addEventListener('mousedown'" in js and 'mouse_match' in js,
        'quick buy aliases are intercepted': 'quick buy' in js and 'buy it now' in js and 'express checkout' in js,
        'double click checkout is guarded': 'checkoutInFlight' in js and 'if (checkoutInFlight)' in js,
        'checkout avoids stale hot cart fast path': 'hasReadyServerCart' not in js and 'checkout_fast_path' not in js and 'checkout_second_chance' not in js,
        'checkout retries official cart read': 'readCartWithRetry' in js,
        'checkout falls back to server cart session': 'return readServerCartSession().then(function (serverItems)' in js,
        'checkout never guesses cart from broad DOM fallback': 'fallback_checkout' not in js and 'cart_strict_empty' in js,
        'cart keepalive syncs in background': 'installCartKeepalive' in js and 'cart_keepalive_installed' in js,
        'cross-origin session posts avoid CORS preflight': "Content-Type': 'text/plain;charset=UTF-8'" in app_py and 'def _json_body' in app_py and 'data = _json_body()' in app_py,
        'app proxy is primary checkout api channel': 'function postJsonWithAppProxy' in js and "zf_action=' + encodeURIComponent(action" in js and "'cart_session'" in js and "'checkout_session'" in js,
        'script event reporting uses beacon fallback': 'navigator.sendBeacon' in js and 'keepalive: true' in js and 'new Image()' in js,
        'cart session errors are deduped and preview-filtered': 'function reportCartSessionError' in js and 'function cartSessionErrorKey' in js and "dragon=fly" in js and 'transient_network' in js and 'reportCartSessionError(err)' in js,
        'admin uploaded branch logos are database-persistent': 'base64.b64encode' in admin_py and 'data:{LOGO_UPLOAD_MIME[ext]};base64' in admin_py and 'file_storage.save' not in admin_py and 'logoIsDataUrl' in admin_dashboard,
        'checkout renders uploaded data-url branch logos': 'data:image\\/' in checkout_js and 'png|jpeg|webp|gif' in checkout_js and 'branding.logo' in checkout_js,
        'app proxy checkout redirect stays on current storefront host': 'function appProxyPath()' in js and 'var proxyPath = appProxyPath();' in js and 'var proxyUrl = (proxyPath || APP_PROXY_CHECKOUT_URL)' in js,
        'native checkout navigation is hijacked': 'installCheckoutNavigationGuard' in js and 'isNativeCheckoutUrl' in js,
        'cross-host Shoplazza native checkout is hijacked': ".myshoplaza.com" in js and "shoplazzaHost" in js and "url.origin !== window.location.origin && !shoplazzaHost" in js,
        'checkout links are rewritten in dom': 'patchCheckoutDom' in js and 'data-zf-native-checkout' in js,
        'native checkout form submit is hijacked': 'submit_match' in js and 'document_submit_match' in js and "data-zf-checkout-start') === '1'" in js,
        'checkout page auto recover': 'recoverNativeCheckoutPage' in js and 'checkout_page_recover' in js,
        'checkout back navigation re-arms storefront intercept without noisy routine reports': 'function recoverStorefrontInterception' in js and "checkout_intercept_recovered" in js and "window.addEventListener('pageshow'" in js and "patchCheckoutDom(document)" in js and "checkout_inflight_stale_recovered" in js and "recoverStorefrontInterception(event && event.persisted ? 'pageshow_bfcache' : 'pageshow', false)" in js and "recoverStorefrontInterception('focus_stale_overlay', true)" in js,
        'broken app proxy page auto recover': 'recoverBrokenAppProxyPage' in js and 'app_proxy_404_recover' in js and 'path !== appPath' in js,
        'history and window.open guarded': 'push_state' in js and 'window_open' in js,
        'location href setter guarded': "interceptNativeCheckoutNavigation('href')" in js,
        'custom code snippet route exists': client.get(f'/b/{BRANCH}/shoplazza-custom-code.txt').status_code == 200,
        'pdp custom code snippet route exists': client.get(f'/b/{BRANCH}/shoplazza-custom-code-pdp.txt').status_code == 200,
        'native checkout extension fallback route exists': client.get(f'/b/{BRANCH}/shoplazza-checkout-extension.js').status_code == 200,
        'spz-cart checkout hook installed': 'installSpzCartCheckoutHook' in js and 'spz_cart_checkout' in js,
        'spz-cart tap checkout attribute is intercepted': 'function hasSpzCheckoutTap' in js and "cart\\.checkout" in js and "'@tap'" in js,
        'guard pending checkout resume': 'resumePendingCheckoutIntercept' in js and 'guard_pending_checkout' in js,
        'buy now direct session redirect': 'createCheckoutSessionAndRedirect([buyNowItem]' in js and 'session_direct_redirect' in js,
        'checkout refreshes cart before redirect': 'Accuracy wins over speed' in js and 'readCartWithRetry(3, 450).then(function (items)' in js,
        'redirect preserves storefront history': 'function redirectWithFallback' in js and 'window.location.assign(url)' in js and 'window.location.replace(url)' not in js,
        'redirect slow path silently retries without customer error toast': 'redirect_retry' in js and 'redirect_slow' in js and 'resetCheckoutUi()' in js and 'Checkout did not open' not in js,
        'buy now checkout is isolated from cart snapshot': "source: 'shoplazza_buy_now'" in js and 'isolateCart: true' in js and 'cartSnapshot: null' in js,
        'buy now form submits preserve direct-buy intent': 'function checkoutSubmitTarget' in js and "form.querySelector('[name=\"buy_now\"]" in js and 'handleCheckout(e, checkoutSubmitTarget(form, e))' in js,
        'own checkout-start form is not self-blocked': "data-zf-checkout-start" in js and "action.indexOf('checkout-start') >= 0" in js,
        'cart checkout direct session before form fallback': "createCheckoutSessionAndRedirect(items, { useCartSession:" in js,
        'sync guard in cart custom code': '__zfPendingCheckoutIntercept' in cart_code and '__zfShoplazzaGuard_' in cart_code,
        'sync guard in pdp custom code': '__zfPendingCheckoutIntercept' in pdp_code and 'scope=pdp' in pdp_code,
        'shoplazza_client sync guard helper': '__zfPendingCheckoutIntercept' in shoplazza_client.build_sync_guard_inline_js(BRANCH, 'https://x.test/checkout-start'),
        'sync guard preserves full return url': 'function cr()' in shoplazza_client.build_sync_guard_inline_js(BRANCH, 'https://x.test/checkout-start') and 'location.origin));return 1' not in shoplazza_client.build_sync_guard_inline_js(BRANCH, 'https://x.test/checkout-start'),
        'sync guard uses stored return url fallback': '__zfShoplazzaLastReturnUrl_' in shoplazza_client.build_sync_guard_inline_js(BRANCH, 'https://x.test/checkout-start') and 'sessionStorage.getItem(rk)' in shoplazza_client.build_sync_guard_inline_js(BRANCH, 'https://x.test/checkout-start'),
        'sync guard app proxy redirect stays on current storefront host': 'u="/apps/zf-checkout-xiaoguang"' in shoplazza_client.build_sync_guard_inline_js(BRANCH, 'https://checkout.example.test/b/peptila/checkout-start', 'https://zhijiede.myshoplaza.com/apps/zf-checkout-xiaoguang') and 'u="https://zhijiede.myshoplaza.com' not in shoplazza_client.build_sync_guard_inline_js(BRANCH, 'https://checkout.example.test/b/peptila/checkout-start', 'https://zhijiede.myshoplaza.com/apps/zf-checkout-xiaoguang'),
        'sync guard fail-closes native checkout without cart session': '__zfStartShoplazzaCheckout' in shoplazza_client.build_sync_guard_inline_js(BRANCH, 'https://x.test/checkout-start') and 'if(rc())return 1;if(hs(src))return 1;return fb(src);' in shoplazza_client.build_sync_guard_inline_js(BRANCH, 'https://x.test/checkout-start') and 'if(nat)return nat.apply' not in shoplazza_client.build_sync_guard_inline_js(BRANCH, 'https://x.test/checkout-start'),
        'sync guard intercepts early checkout clicks during slow load': 'document.addEventListener("click",oc,true)' in shoplazza_client.build_sync_guard_inline_js(BRANCH, 'https://x.test/checkout-start') and 'document.addEventListener("submit",os,true)' in shoplazza_client.build_sync_guard_inline_js(BRANCH, 'https://x.test/checkout-start') and 'function cn(n)' in shoplazza_client.build_sync_guard_inline_js(BRANCH, 'https://x.test/checkout-start') and 'rt(src||"early_click")' in shoplazza_client.build_sync_guard_inline_js(BRANCH, 'https://x.test/checkout-start'),
        'sync guard intercepts pre-click touch and pointer checkout during slow load': '"pointerdown","touchstart","mousedown"' in shoplazza_client.build_sync_guard_inline_js(BRANCH, 'https://x.test/checkout-start') and 'early_"+t' in shoplazza_client.build_sync_guard_inline_js(BRANCH, 'https://x.test/checkout-start') and 'document.addEventListener("keydown",ok,true)' in shoplazza_client.build_sync_guard_inline_js(BRANCH, 'https://x.test/checkout-start'),
        'sync guard intercepts programmatic native checkout navigation during slow load': 'window.open=function' in shoplazza_client.build_sync_guard_inline_js(BRANCH, 'https://x.test/checkout-start') and 'history.pushState=function' in shoplazza_client.build_sync_guard_inline_js(BRANCH, 'https://x.test/checkout-start') and 'history.replaceState=function' in shoplazza_client.build_sync_guard_inline_js(BRANCH, 'https://x.test/checkout-start') and 'HTMLFormElement.prototype' in shoplazza_client.build_sync_guard_inline_js(BRANCH, 'https://x.test/checkout-start') and 'early_form_submit' in shoplazza_client.build_sync_guard_inline_js(BRANCH, 'https://x.test/checkout-start'),
        'sync guard early click skips add to cart': 'add to cart' in shoplazza_client.build_sync_guard_inline_js(BRANCH, 'https://x.test/checkout-start') and 'return -1;' in shoplazza_client.build_sync_guard_inline_js(BRANCH, 'https://x.test/checkout-start'),
        'main script exposes guard checkout entry': '__zfStartShoplazzaCheckout' in js and 'external_start' in js,
        'app proxy checkout redirect variable': 'APP_PROXY_CHECKOUT_URL' in js and 'session_redirect_proxy' in js,
        'checkout return url bypasses exit offer back trap': 'if (cfg && cfg.return_url) return;' in checkout_js and 'history.pushState({ zfExitOffer: true }' in checkout_js,
        'shipping note and free hint are configurable': 'shipping_note' in shoplazza_client.parse_shoplazza_form({
            'shipping_note': 'Custom tracked delivery',
            'free_shipping_hint': 'Only {amount} away from free shipping',
        }).keys(),
        'checkout shows free shipping as text': "shipping === 0 ? 'Free'" in checkout_js and 'freeShippingHint(ship' in checkout_js and "money(amount, 'USD')" not in checkout_js,
        'checkout sends enriched browser info': 'function browserInfo()' in checkout_js and 'screen_height' in checkout_js and 'time_zone_offset' in checkout_js,
        'checkout sends payment data country': "country: countryCode || 'US'" in checkout_js,
        'checkout aligns payment payload with standard branch': 'requires_3ds: false' in checkout_js and 'java_script_enabled: true' in checkout_js,
        'checkout validates card number before gateway submission': 'function cardNumberValidation' in checkout_js and "card_number_' + cardValidation.reason" in checkout_js and 'Please enter the full credit card number.' in checkout_js and 'total % 10 == 0' in app_py and "payment_data['card_number'] = card_number" in app_py and "re.sub(r'\\D+', '', _first_nonempty(payment_data.get('card_number')))" in payment_providers_py,
        'mobile order summary default state is configurable': 'mobile_summary_default_open' in models_py and 'checkout_ui' in app_py and 'mobileSummary.dataset.summaryReady' in checkout_js and "name=\"mobile_summary_default_open\"" in branch_dashboard,
        'super admin order table shows branch fee amount only when available': '<th>手续费</th>' in admin_dashboard and 'order.branch_id and order.fee_amount_cents' in admin_dashboard and 'colspan="13"' in admin_dashboard,
        'super admin can trigger Shoplazza checkout extension deploy': 'deploy_shoplazza_extension' in admin_py and 'shoplazza app deploy' in admin_py and 'shoplazza_extension_status' in models_py and '部署 Extension' in admin_dashboard,
        'checkout extension deploy avoids writing Shoplazza token to disk': 'SHOPLAZZA_TOKEN' in admin_py and 'env[\'SHOPLAZZA_TOKEN\'] = token' in admin_py and 'json.dump(extension_json' in admin_py and 'access_token' not in admin_py.split('def _write_checkout_extension_project', 1)[1].split('def _render_checkout_extension_source', 1)[0],
        'checkout extension deploy installs node dependencies before cli deploy': "'shoplazza-extension-ui': 'latest'" in admin_py and "'install', '--omit=dev'" in admin_py and 'SHOPLAZZA_EXTENSION_SKIP_NPM_INSTALL' in admin_py,
        'checkout extension deploy is isolated per Shoplazza branch': "return os.path.join(base_dir, branch.slug)" in admin_py and "f'zf-native-redirect-{branch.slug}'" in admin_py,
        'checkout extension deploy prevents duplicate in-flight jobs': "shoplazza_extension_status == 'deploying'" in admin_py and '正在部署中' in admin_py and 'timedelta(minutes=20)' in admin_py and 'shoplazza_extension_started_at' in models_py,
        'checkout displays encrypted payment trust note': 'payment-secure-note' in checkout_js and 'Secure encrypted card payment' in checkout_js and '.payment-secure-note' in checkout_html,
        'checkout validates country and required province before payment': 'function selectedCountryCode' in checkout_js and 'function provinceRequiredForCountry' in checkout_js and "country_invalid" in checkout_js and "province_missing" in checkout_js,
        'checkout assists postal and phone formatting by country': 'function formatPostalCodeForCountry' in checkout_js and 'function normalizePhoneForCountry' in checkout_js and 'installAddressAssist()' in checkout_js and 'applyCountrySelection(snapshotCountry, { persist: false })' in checkout_js,
        'checkout address autocomplete is optional google places enhancement': 'function installAddressAutocomplete' in checkout_js and 'maps.googleapis.com/maps/api/js?libraries=places' in checkout_js and 'address_autocomplete_selected' in checkout_js and '_address_autocomplete_config' in app_py,
        'mobile validation errors avoid full red bottom wash': "toast.style.background = type === 'pending' ? '#3b2f14' : type === 'success' ? '#0f5132' : '#111827';" in checkout_js and "box.style.background = '#fff';" in checkout_js,
        'mobile order summary has dashed shine hint': '.mobile-summary-hint::before' in checkout_html and 'summaryDashGlow' in checkout_html and 'Tap to view order details' in checkout_html,
        'checkout shows mobile toast for important payment feedback': 'function showCheckoutToast' in checkout_js and "checkout-toast" in checkout_js and "showCheckoutToast(type, message)" in checkout_js,
        'checkout distinguishes local submit failures from gateway card declines': 'function paymentHasGatewayReference' in checkout_js and 'function paymentFailureGuidance' in checkout_js and 'Your payment was not submitted' in checkout_js and 'gatewayReached ?' in checkout_js,
        'checkout has 3ds manual fallback': 'function showVerificationFallback' in checkout_js and 'payment_3ds_manual_continue' in checkout_js and 'payment_3ds_redirect_stalled' in checkout_js,
        'checkout keeps pay button locked after 3ds redirect starts': 'let verificationRedirecting = false' in checkout_js and 'verificationRedirecting = true' in checkout_js and "btn.textContent = 'Complete bank verification'" in checkout_js,
        'checkout locks payment before customer save and polls pending status': 'let checkoutPaymentInFlight = false' in checkout_js and 'await saveCheckoutCustomer' in checkout_js and 'function pollCheckoutPaymentStatus' in checkout_js and "response.status === 409" in checkout_js,
        'checkout scrolls customers to visible validation errors': 'function scrollToCheckoutTarget' in checkout_js and 'function showValidationError' in checkout_js and "showInlineResult('error', message, { target: first || null })" in checkout_js and "showValidationError('Please complete contact and shipping details.'" in checkout_js and "scrollToCheckoutTarget(box)" in checkout_js,
        'checkout routes 3ds through automatic verify bridge': 'function paymentVerifyBridgeUrl' in checkout_js and "'/payment-verify/' + encodeURIComponent" in checkout_js and "?bridge=1" in checkout_js and 'redirectToPaymentVerification(paymentVerifyBridgeUrl(orderId), orderId)' in checkout_js,
        'checkout normalizes resumed 3ds redirects to bridge fallback': 'function ensureBridgeVerificationUrl' in checkout_js and "target.searchParams.set('bridge', '1')" in checkout_js and 'redirectToPaymentVerification(ensureBridgeVerificationUrl(result.next_action.redirect_url, orderId), orderId)' in checkout_js,
        'checkout does not show 3ds fallback before first navigation attempt': "reportCheckoutEvent('payment_3ds_redirect'" in checkout_js and "navigate();\n        [220, 900, 3500]" in checkout_js and "}, 8000);" in checkout_js,
        'checkout return keeps polling pending 3ds status': 'fetchWithTimeout' in checkout_js and 'pollCheckoutPaymentStatus(orderId, snapshot, btn' in checkout_js and 'Bank verification still needs to be completed' in checkout_js and 'We are confirming your payment. Please keep this page open' in checkout_js,
        'payment submit timeout confirms instead of prompting duplicate retry': "fetchWithTimeout('/api/v1/payment'" in checkout_js and 'Your payment request may still be processing' in checkout_js and 'pollCheckoutPaymentStatus(orderId, confirmationSnapshot, btn, original)' in checkout_js,
        'unknown payment status keeps payment locked': 'function lockWith(message)' in checkout_js and "lockWith('Payment is still being confirmed" in checkout_js and 'before trying another payment' in checkout_js,
        'paid checkout session renders confirmation instead of payment form': "const paidSession = String(cfg.status || '').toLowerCase() === 'paid'" in checkout_js and 'cfg.payment_order && cfg.payment_order.merchant_order_id' in checkout_js and 'renderPaymentSuccessPage(customerConfirmationSnapshotFromConfig(cfg, orderId), result)' in checkout_js,
        'checkout session expiry disables payment button': 'let checkoutExpired = false' in checkout_js and 'function applyCheckoutExpiredState' in checkout_js and "btn.textContent = 'Checkout expired'" in checkout_js and 'This checkout session has expired. Please return to the store' in checkout_js,
        'checkout countdown is capped to configured reservation minutes': 'const configuredDeadline = Date.now() + minutes * 60 * 1000' in checkout_js and 'Math.min(serverDeadline, configuredDeadline)' in checkout_js and 'timedelta(minutes=10)' in app_py and "isoformat() + 'Z'" in app_py,
        'checkout shows confirming view before fetch on payment return': 'function enterPaymentConfirmingView' in checkout_js and 'if (paymentReturnMode()) {\n            enterPaymentConfirmingView();' in checkout_js and 'Confirming your payment' in checkout_js,
        'checkout hides reservation countdown and exit offer on payment return': 'if (!restoringPaymentReturn && !paidSession) {\n            startCountdown(cfg);\n            installExitOffer(cfg);' in checkout_js,
        'checkout html prevents first paint payment form on payment return': 'payment-return-mode' in checkout_html and "new URLSearchParams(window.location.search).get('payment_return')" in checkout_html and 'id="payment-return-initial"' in checkout_html and 'html.payment-return-mode .summary-card' in checkout_html and 'html.payment-return-mode #store-title' in checkout_html,
        'checkout loading fetch has customer recovery timeout': 'function fetchWithTimeout' in checkout_js and 'renderCheckoutLoadError' in checkout_js and 'Checkout needs to be refreshed' in checkout_js,
        'payment return can resume unfinished 3ds verification': 'id="continue-verification"' in app_py and 'function showContinueVerification' in app_py and "if (!resp.ok) throw new Error('status_http_'" in app_py and 'Order reference' in app_py and 'Try another card' in app_py,
        'payment return status lookup failure does not invite duplicate retry': 'function fetchWithTimeout(url, options, timeoutMs)' in app_py and "fetchWithTimeout(statusUrl" in app_py and "setResult('pending', 'Still confirming', 'We could not load this payment status yet" in app_py,
        'payment return redirects all checkout states back to checkout': 'def _checkout_payment_return_url' in app_py and 'payment_return={quote(state, safe="")}' in app_py and "return_state = 'success' if is_success else 'failed' if is_failed else 'pending'" in app_py,
        'status api returns 3ds bridge fallback url': 'result[\'next_action\']' in app_py and '?bridge=1' in app_py,
        'payment return fallback avoids browser history back': 'def _checkout_store_return_url' in app_py and 'store_return_action' in app_py and 'javascript:history.back' not in app_py,
        'payment return missing order reference is terminal': 'missing_order_reference' in app_py and 'Payment status unavailable' in app_py,
        'checkout-start paid session redirects to confirmation': "if existing_session.status == 'paid':" in app_py and "_checkout_payment_return_url(paid_order, 'success')" in app_py,
        'checkout-start continue entry reopens existing checkout': "continue_checkout = request.form.get('zf_continue') == '1'" in app_py and "zf_continue=1" in app_py and "target = f'/b/{b.slug}/?session={existing_session.token}' if continue_checkout" in app_py,
        'checkout-start errors show recovery page': 'def checkout_start_recovery_page' in app_py and 'Checkout needs to be refreshed' in app_py and 'Return to store' in app_py,
        'gateway card declines do not return service-error status': "return jsonify(result), 402" in app_py and "error_code == 'REQUEST_FAILED'" in app_py and "return jsonify(result), 502" in app_py,
        'payment return treats expired 3ds as terminal failure': "code === 'THREEDS_EXPIRED'" in app_py,
        'paid checkout confirmation does not recalculate live branch pricing': "if session.status == 'paid':" in app_py and 'cart_summary = dict(stored_summary or {})' in app_py and "if 'charge_total_cents' not in cart_summary:" in app_py,
        'payment return renders mature success confirmation': 'success-hero' in app_py and 'Paid amount' in app_py and 'Contact and delivery' in app_py and 'After-sales support' in app_py and 'Print confirmation' in app_py,
        'payment records whether a failed submit reached the gateway': "'provider_stage': 'created_before_provider'" in app_py and "'credential_validation_failed'" in app_py and "'provider_request_failed'" in app_py and "'gateway_reached': False" in app_py,
        'Hitoppay diagnostics keep request snapshot without raw card cvv or mdkey': 'provider_request_snapshot' in payment_providers_py and 'sensitive_fields_omitted' in payment_providers_py and "'card', 'security_code', 'mdkey'" in payment_providers_py and 'cvv_length' in payment_providers_py and 'mdkey_fingerprint' in payment_providers_py,
        'admin explains HT:-01 without treating it as confirmed gateway decline': 'def payment_flow_diagnostic' in admin_py and '旧订单未记录四方交易号' in admin_py and 'ht:-01' in admin_py and '支付链路诊断' in admin_dashboard and '是否到达四方' in admin_dashboard and '原始返回消息' in admin_dashboard,
        'admin does not flag successful orders missing provider id': '支付成功，订单已完成。' in admin_py and '成功订单不再按“未生成四方交易号”异常处理' in admin_py,
        'payment verify bridge defaults to server-side 3ds redirect': "def payment_verify(" in app_py and "verify_server_redirect" in app_py and "return redirect(redirect_url, code=302)" in app_py and "request.args.get('bridge') != '1'" in app_py,
        'payment verify bridge tracks fallback 3ds redirects': "def payment_verify(" in app_py and "verify_auto_redirect" in app_py and "verify_redirect_slow" in app_py and "verify_redirect_stalled" in app_py and "three_ds_events" in app_py,
        'payment verify bridge only shows fallback after stalled redirect': 'id="verify-card" class="card"' in app_py and '.fallback {{ display:none;' in app_py and 'function showFallback()' in app_py and "report('verify_redirect_stalled', '');\n          showFallback();\n        }}\n      }} catch (_) {{}}\n    }}, 8000);" in app_py and 'Secure bank verification' in app_py and 'did not open automatically' not in app_py and 'aria-hidden="true">✓</div>' not in app_py,
        'payment verify bridge reassures customers about duplicate charges': 'You will not be charged twice' in app_py and 'No duplicate charge' in app_py and "link.textContent = 'Opening...'" in app_py,
        'checkout reports ad webview environment': 'function browserEnvTag' in checkout_js and 'env=tiktok_webview' in checkout_js and 'env=meta_webview' in checkout_js,
        'shoplazza storefront script reports ad webview environment': 'function browserEnvTag' in js and 'env=tiktok_webview' in js and 'env=meta_webview' in js,
        'checkout pre-fills customer snapshot from native fallback': 'function prefillCheckoutCustomer' in checkout_js and "setFieldValue('email', customer.email)" in checkout_js and "setFieldValue('address', address.address1)" in checkout_js,
        'checkout session branch overrides path branch': 'let activeBranchSlug = pathBranchSlug' in checkout_js and 'activeBranchSlug = cfg.branch || cfg.branch_slug' in checkout_js and 'branch_slug: activeBranchSlug' in checkout_js,
        'checkout renders mature payment success page': 'function renderPaymentSuccessPage' in checkout_js and 'Paid amount' in checkout_js and 'Items in this order' in checkout_js and 'Contact and delivery' in checkout_js and 'After-sales support' in checkout_js and 'window.location.assign(returnUrl)' in checkout_js,
        'checkout restores payment state after 3ds return redirect': 'function paymentReturnMode' in checkout_js and 'function restorePaymentReturnStatus' in checkout_js and 'customerConfirmationSnapshotFromConfig' in checkout_js and 'Confirming your payment result' in checkout_js and 'renderCheckoutForm(cfg)' in checkout_js,
        'checkout success page prefers Shoplazza query code without cross-domain order button': 'shoplazza_order' in checkout_js and 'storeOrder.query_code' in checkout_js and 'success-view-order' not in checkout_js and 'Payment reference' in checkout_js,
        'checkout fires per-branch purchase pixels': 'function installMarketingPixels' in checkout_js and 'function trackMarketingPurchase' in checkout_js and "trackSingle', pixels.meta_pixel_id, 'Purchase'" in checkout_js and "ttq.track('CompletePayment'" in checkout_js and "gtag('event', 'purchase'" in checkout_js,
        'checkout purchase pixels use dedupe ids': "const eventId = 'purchase_' + snapshot.orderId" in checkout_js and '{ eventID: eventId }' in checkout_js and 'event_id: eventId' in checkout_js and 'transaction_id: snapshot.orderId' in checkout_js,
        'branch funnel displays webview and 3ds monitoring': '3DS 验证兜底' in branch_dashboard and '广告内核支付表现' in branch_dashboard and 'funnel.webview_rows' in branch_dashboard,
        'app proxy route redirects to checkout-start': client.get(
            f'/api/v1/shoplazza/app-proxy/{BRANCH}/go?return_url=https://audit.myshoplaza.com',
            follow_redirects=False,
        ).status_code in (302, 303),
    }
    for name, ok in checks.items():
        if ok:
            audit.ok(f'script: {name}')
        else:
            audit.bug(3, f'script missing {name}', 'generated JS check failed')

    extension_js = client.get(f'/b/{BRANCH}/shoplazza-checkout-extension.js').get_data(as_text=True)
    if (
        "import { extend } from 'shoplazza-extension-ui';" in extension_js
        and 'Checkout::RenderBefore' in extension_js
        and 'function readProducts()' in extension_js
        and 'function readCheckoutContext()' in extension_js
        and 'store.getPrices ? store.getPrices()' in extension_js
        and 'addressApi.getShippingAddress ? addressApi.getShippingAddress()' in extension_js
        and "source: refer && refer.source === 'buy_now' ? 'shoplazza_native_checkout_buy_now' : 'shoplazza_native_checkout'" in extension_js
        and 'CheckoutAPI.step.locationHref(url)' in extension_js
        and 'SESSION_URL' in extension_js
        and 'zf-native-redirect-overlay' in extension_js
        and 'function ensureOverlay()' in extension_js
        and 'position:fixed;inset:0' in extension_js
        and 'zf-native-redirect-btn' in extension_js
        and 'setTimeout(function () { revealManualButton(url); }, 2500);' in extension_js
        and 'revealManualButton(url);\n    setTimeout' not in extension_js
    ):
        audit.ok('Shoplazza native checkout extension fallback reads official context and redirects')
    else:
        audit.bug(3, 'Shoplazza native checkout extension fallback incomplete', extension_js[:1200])

    proxy_redirect = client.get(
        f'/api/v1/shoplazza/app-proxy/{BRANCH}/go?cart_session=proxy-cart-token&return_url=https://audit.myshoplaza.com/cart',
        headers={'X-Forwarded-Host': 'zhijiede.myshoplaza.com', 'X-Forwarded-Proto': 'https'},
        follow_redirects=False,
    )
    proxy_location = proxy_redirect.headers.get('Location') or ''
    if (
        proxy_redirect.status_code in (302, 303)
        and '/b/' in proxy_location
        and not proxy_location.startswith('/b/')
        and not proxy_location.startswith('https://zhijiede.myshoplaza.com/b/')
    ):
        audit.ok('Shoplazza App Proxy redirect uses absolute checkout host')
    else:
        audit.bug(3, 'Shoplazza App Proxy redirect leaked store host', f'status={proxy_redirect.status_code} location={proxy_location}')

    proxy_cart = client.post(
        f'/api/v1/shoplazza/app-proxy/{BRANCH}/go?zf_action=cart_session',
        data=json.dumps({
            'items': [{'product_id': 'p-proxy', 'variant_id': 'v-proxy', 'qty': 1}],
            'mode': 'replace',
            'return_url': 'https://audit.myshoplaza.com/cart',
        }),
        content_type='text/plain;charset=UTF-8',
    )
    proxy_cart_data = proxy_cart.get_json() or {}
    proxy_cart_token = proxy_cart_data.get('cart_session_id')
    if proxy_cart.status_code == 200 and proxy_cart_token and proxy_cart_data.get('count') == 1:
        audit.ok('Shoplazza App Proxy same-origin cart session API works')
    else:
        audit.bug(3, 'Shoplazza App Proxy cart session API failed', f'status={proxy_cart.status_code} data={proxy_cart_data}')
    cleanup({'cart': proxy_cart_token})

    forwarded_cart = client.post(
        '/api/v1/shoplazza/cart-session',
        json={
            'branch': BRANCH,
            'items': [{'product_id': 'p-forwarded', 'variant_id': 'v-forwarded', 'qty': 1}],
            'mode': 'replace',
        },
        headers={'X-Forwarded-Host': 'zhijiede.myshoplaza.com', 'X-Forwarded-Proto': 'https'},
    )
    forwarded_data = forwarded_cart.get_json() or {}
    forwarded_url = forwarded_data.get('checkout_start_url') or ''
    if forwarded_cart.status_code == 200 and forwarded_url and 'myshoplaza.com/b/' not in forwarded_url:
        audit.ok('Shoplazza forwarded store host does not poison checkout URLs')
    else:
        audit.bug(3, 'Shoplazza forwarded store host poisoned checkout URL', f'status={forwarded_cart.status_code} url={forwarded_url}')
    cleanup({'cart': forwarded_data.get('cart_session_id')})

    with app.app_context():
        branch = Branch.query.filter_by(slug=BRANCH).first()
        old_status = branch.shoplazza_script_status
        branch.shoplazza_script_status = 'unbound'
        db.session.commit()
    try:
        disabled_js = client.get(f'/b/{BRANCH}/shoplazza-cart.js').get_data(as_text=True)
        disabled_start = client.get(f'/b/{BRANCH}/checkout-start?return_url=https://audit.myshoplaza.com/cart')
        if (
            'ShoplazzaCheckoutDisabled' in disabled_js
            and 'createCheckoutSession' not in disabled_js
            and disabled_start.status_code == 410
            and 'Headless checkout is unbound' in disabled_start.get_data(as_text=True)
        ):
            audit.ok('unbound Shoplazza branch disables residual checkout intercept endpoints')
        else:
            audit.bug(3, 'unbound branch still serves active checkout intercepts', f'js={disabled_js[:160]} status={disabled_start.status_code}')
    finally:
        with app.app_context():
            branch = Branch.query.filter_by(slug=BRANCH).first()
            branch.shoplazza_script_status = old_status
            db.session.commit()

    with patch.dict('os.environ', {'ADMIN_PASSWORD': 'audit-admin-password'}):
        client.post('/admin/login', data={'action': 'login', 'password': 'audit-admin-password'})
        admin_resp = client.get('/admin/login')
    admin_html = admin_resp.get_data(as_text=True)
    if (
        admin_resp.status_code == 200
        and '店匠回传' in admin_html
        and '支付渠道 name' in admin_html
        and '最近 /payment/channels 探测结果' in admin_html
        and '主题诊断' in admin_html
        and '店匠跳转监控' in admin_html
        and '错误事件明细' in admin_html
        and '最近事件明细' in admin_html
        and 'monitor_hours' in admin_html
        and 'copy-field' in admin_html
        and '悬停查看完整内容，双击复制' in admin_html
        and "navigator.clipboard.writeText" in admin_html
    ):
        audit.ok('admin page renders Shoplazza writeback diagnostics, payment mapping, copy UX, and theme diagnostics')
    else:
        audit.bug(3, 'admin page failed to render Shoplazza diagnostics/channel mapping', f'status={admin_resp.status_code} body={admin_html[:240]}')

    from models import CheckoutScriptEvent
    from shoplazza_monitor import record_checkout_script_event, script_event_stats

    with app.app_context():
        branch = Branch.query.filter_by(slug=BRANCH).first()
        if branch:
            old_logo = branch.branch_logo_url
            old_pixels = (branch.meta_pixel_id, branch.tiktok_pixel_id, branch.google_tag_id, branch.google_ads_send_to)
            branch.branch_logo_url = 'data:image/png;base64,YXVkaXQtbG9nbw=='
            branch.meta_pixel_id = '111111111111111'
            branch.tiktok_pixel_id = 'TTPIXELA'
            branch.google_tag_id = 'G-AUDITA'
            branch.google_ads_send_to = 'AW-111/labelA'
            other = Branch.query.filter_by(slug='audit-other').first()
            created_other = other is None
            old_other_logo = other.branch_logo_url if other else None
            old_other_pixels = (other.meta_pixel_id, other.tiktok_pixel_id, other.google_tag_id, other.google_ads_send_to) if other else None
            if not other:
                other = Branch(
                    slug='audit-other',
                    name='Audit Other',
                    password_hash=generate_password_hash('audit-password'),
                    fee_rate_pct=0,
                    branch_type='shoplazza',
                    active=True,
                    branch_logo_url='/static/uploads/branch_logos/audit-b.png',
                    meta_pixel_id='222222222222222',
                    tiktok_pixel_id='TTPIXELB',
                    google_tag_id='G-AUDITB',
                    google_ads_send_to='AW-222/labelB',
                )
                db.session.add(other)
            else:
                other.branch_logo_url = '/static/uploads/branch_logos/audit-b.png'
                other.meta_pixel_id = '222222222222222'
                other.tiktok_pixel_id = 'TTPIXELB'
                other.google_tag_id = 'G-AUDITB'
                other.google_ads_send_to = 'AW-222/labelB'
            db.session.commit()
            a_cfg = client.get(f'/api/v1/checkout/config?branch={BRANCH}').get_json() or {}
            b_cfg = client.get('/api/v1/checkout/config?branch=audit-other').get_json() or {}
            if (a_cfg.get('branding') or {}).get('logo') == 'data:image/png;base64,YXVkaXQtbG9nbw==' and (b_cfg.get('branding') or {}).get('logo') == '/static/uploads/branch_logos/audit-b.png':
                audit.ok('checkout config isolates branch logos')
            else:
                audit.bug(3, 'checkout config leaks branch logo', f'a={a_cfg.get("branding")} b={b_cfg.get("branding")}')
            a_pixels = a_cfg.get('marketing_pixels') or {}
            b_pixels = b_cfg.get('marketing_pixels') or {}
            if (
                a_pixels.get('meta_pixel_id') == '111111111111111'
                and a_pixels.get('tiktok_pixel_id') == 'TTPIXELA'
                and a_pixels.get('google_tag_id') == 'G-AUDITA'
                and a_pixels.get('google_ads_send_to') == 'AW-111/labelA'
                and b_pixels.get('meta_pixel_id') == '222222222222222'
                and b_pixels.get('tiktok_pixel_id') == 'TTPIXELB'
                and b_pixels.get('google_tag_id') == 'G-AUDITB'
                and b_pixels.get('google_ads_send_to') == 'AW-222/labelB'
            ):
                audit.ok('checkout config isolates branch marketing pixels')
            else:
                audit.bug(3, 'checkout config leaks branch marketing pixels', f'a={a_pixels} b={b_pixels}')
            if created_other:
                db.session.delete(other)
            else:
                other.branch_logo_url = old_other_logo
                other.meta_pixel_id, other.tiktok_pixel_id, other.google_tag_id, other.google_ads_send_to = old_other_pixels
            branch.branch_logo_url = old_logo
            branch.meta_pixel_id, branch.tiktok_pixel_id, branch.google_tag_id, branch.google_ads_send_to = old_pixels
            db.session.commit()

            old_shipping = (
                branch.shipping_fee_cents,
                branch.shipping_label,
                branch.shipping_rules_json,
                branch.shipping_note,
                branch.free_shipping_hint,
            )
            ship_other = Branch.query.filter_by(slug='audit-ship-other').first()
            created_ship_other = ship_other is None
            old_ship_other = None
            if ship_other:
                old_ship_other = (
                    ship_other.shipping_fee_cents,
                    ship_other.shipping_label,
                    ship_other.shipping_rules_json,
                    ship_other.shipping_note,
                    ship_other.free_shipping_hint,
                )
            else:
                ship_other = Branch(
                    slug='audit-ship-other',
                    name='Audit Shipping Other',
                    password_hash=generate_password_hash('audit-password'),
                    fee_rate_pct=0,
                    branch_type='shoplazza',
                    active=True,
                )
                db.session.add(ship_other)
                db.session.flush()
            branch.shipping_fee_cents = 111
            branch.shipping_label = 'Audit A Shipping'
            branch.shipping_rules_json = json.dumps([{'min_subtotal_cents': 10000, 'shipping_cents': 0, 'label': 'Audit A Free'}])
            branch.shipping_note = 'Audit A delivery note'
            branch.free_shipping_hint = 'Audit A add {amount}'
            ship_other.shipping_fee_cents = 2222
            ship_other.shipping_label = 'Audit B Shipping'
            ship_other.shipping_rules_json = json.dumps([{'min_subtotal_cents': 5000, 'shipping_cents': 0, 'label': 'Audit B Free'}])
            ship_other.shipping_note = 'Audit B delivery note'
            ship_other.free_shipping_hint = 'Audit B add {amount}'
            db.session.commit()
            ship_tokens = {}
            try:
                a_cfg = client.get(f'/api/v1/checkout/config?branch={BRANCH}').get_json() or {}
                b_cfg = client.get('/api/v1/checkout/config?branch=audit-ship-other').get_json() or {}
                a_ship = a_cfg.get('shipping') or {}
                b_ship = b_cfg.get('shipping') or {}
                if (
                    a_ship.get('label') == 'Audit A Shipping'
                    and a_ship.get('note') == 'Audit A delivery note'
                    and b_ship.get('label') == 'Audit B Shipping'
                    and b_ship.get('note') == 'Audit B delivery note'
                    and (b_ship.get('rules') or [{}])[0].get('label') == 'Audit B Free'
                ):
                    audit.ok('checkout config isolates branch shipping settings')
                else:
                    audit.bug(3, 'checkout config leaks branch shipping settings', f'a={a_ship} b={b_ship}')

                item_payload = {'items': [{'product_id': 'p-ship', 'variant_id': 'v-ship', 'qty': 1}]}
                a_session = client.post('/api/v1/checkout/session', json={'branch': BRANCH, **item_payload}).get_json() or {}
                b_session = client.post('/api/v1/checkout/session', json={'branch': 'audit-ship-other', **item_payload}).get_json() or {}
                ship_tokens['a'] = a_session.get('session_id')
                ship_tokens['b'] = b_session.get('session_id')
                a_cart = a_session.get('cart') or {}
                b_cart = b_session.get('cart') or {}
                if a_cart.get('shipping_cents') == 111 and b_cart.get('shipping_cents') == 2222:
                    audit.ok('checkout sessions isolate branch shipping totals')
                else:
                    audit.bug(3, 'checkout session shipping totals leak across branches', f'a={a_cart} b={b_cart}')

                stale = CheckoutSession.query.filter_by(token=ship_tokens.get('a')).first()
                if stale:
                    stale.cart_summary_json = json.dumps({
                        'items': [{'product_id': 'p-ship', 'variant_id': 'v-ship', 'qty': 1, 'price_cents': 2500, 'line_cents': 2500, 'name': 'Audit item'}],
                        'currency': 'USD',
                        'subtotal_cents': 2500,
                        'original_subtotal_cents': 2500,
                        'total_discount_cents': 0,
                        'shipping_cents': 9999,
                        'total_cents': 12499,
                    }, ensure_ascii=False)
                    branch.shipping_fee_cents = 3333
                    db.session.commit()
                    refreshed = client.get(f'/api/v1/checkout/session/{stale.token}').get_json() or {}
                    refreshed_cart = refreshed.get('cart') or {}
                    db.session.expire_all()
                    persisted = CheckoutSession.query.filter_by(token=stale.token).first()
                    persisted_cart = persisted.cart_summary() if persisted else {}
                    if (
                        refreshed_cart.get('shipping_cents') == 3333
                        and refreshed_cart.get('total_cents') == 5833
                        and persisted_cart.get('shipping_cents') == 3333
                        and persisted_cart.get('total_cents') == 5833
                    ):
                        audit.ok('checkout session refreshes latest branch shipping rules')
                    else:
                        audit.bug(3, 'checkout session uses stale shipping rules', f'cart={refreshed_cart} persisted={persisted_cart}')
            finally:
                for token in ship_tokens.values():
                    if token:
                        row = CheckoutSession.query.filter_by(token=token).first()
                        if row:
                            db.session.delete(row)
                (
                    branch.shipping_fee_cents,
                    branch.shipping_label,
                    branch.shipping_rules_json,
                    branch.shipping_note,
                    branch.free_shipping_hint,
                ) = old_shipping
                if created_ship_other:
                    db.session.delete(ship_other)
                elif old_ship_other:
                    (
                        ship_other.shipping_fee_cents,
                        ship_other.shipping_label,
                        ship_other.shipping_rules_json,
                        ship_other.shipping_note,
                        ship_other.free_shipping_hint,
                    ) = old_ship_other
                db.session.commit()
            branch_admin_slug = 'audit-branch-admin'
            admin_branch = Branch.query.filter_by(slug=branch_admin_slug).first()
            if admin_branch:
                CheckoutScriptEvent.query.filter_by(branch_id=admin_branch.id).delete(synchronize_session=False)
                CheckoutSession.query.filter_by(branch_id=admin_branch.id).delete(synchronize_session=False)
                PaymentOrder.query.filter_by(branch_id=admin_branch.id).delete(synchronize_session=False)
                db.session.delete(admin_branch)
                db.session.commit()
            admin_branch = Branch(
                slug=branch_admin_slug,
                name='Audit Branch Admin',
                password_hash=generate_password_hash('audit-password'),
                fee_rate_pct=7.5,
                branch_type='shoplazza',
                active=True,
                checkout_layout='steps',
                shoplazza_store_host='locked-store.myshoplaza.com',
                shipping_fee_cents=999,
                shipping_label='Locked Shipping',
            )
            db.session.add(admin_branch)
            db.session.commit()
            try:
                login_resp = client.post(f'/b/{branch_admin_slug}/admin', data={'action': 'login', 'password': 'audit-password'})
                save_resp = client.post(f'/b/{branch_admin_slug}/admin', data={
                    'action': 'update_shoplazza_settings',
                    'settings_js_ready': '1',
                    'name': 'Tampered Name',
                    'fee_rate_pct': '0',
                    'password': 'hacked-password',
                    'shoplazza_store_host': 'evil.myshoplaza.com',
                    'shoplazza_access_token': 'evil-token',
                    'checkout_layout': 'single',
                    'mobile_summary_default_open': '1',
                    'shipping_fee': '4.99',
                    'shipping_label': 'Branch Admin Shipping',
                    'shipping_note': 'Branch admin note',
                    'free_shipping_hint': 'Branch admin add {amount}',
                    'shipping_rules_mode': 'visual',
                    'shipping_min_subtotal[]': ['100'],
                    'shipping_amount[]': ['0'],
                    'shipping_rule_label[]': ['Branch Admin Free'],
                    'discount_source': 'local',
                    'discount_rules_mode': 'visual',
                    'discount_code[]': ['SAVE7'],
                    'discount_type[]': ['percent'],
                    'discount_value[]': ['7'],
                    'discount_min_subtotal[]': ['50'],
                    'discount_max_discount[]': [''],
                    'discount_label[]': ['Branch Admin 7%'],
                    'exit_offer_enabled': '1',
                    'exit_offer_code': 'SAVE7',
                    'exit_offer_kicker': 'Branch Kicker',
                    'exit_offer_title': 'Branch Title',
                    'exit_offer_message': 'Branch Message',
                    'exit_offer_image_url': 'https://cdn.example.com/offer.jpg',
                    'exit_offer_apply_text': 'Use it',
                    'exit_offer_decline_text': 'Skip',
                    'meta_pixel_id': '333333333333333',
                    'tiktok_pixel_id': 'TTBRANCHADMIN',
                    'google_tag_id': 'G-BRANCHADMIN',
                    'google_ads_send_to': 'AW-333/branchLabel',
                })
                db.session.expire_all()
                admin_branch = Branch.query.filter_by(slug=branch_admin_slug).first()
                rules = json.loads(admin_branch.shipping_rules_json or '[]')
                discounts = json.loads(admin_branch.discount_rules_json or '[]')
                branch_admin_cfg = client.get(f'/api/v1/checkout/config?branch={branch_admin_slug}').get_json() or {}
                protected_ok = (
                    admin_branch.name == 'Audit Branch Admin'
                    and abs(float(admin_branch.fee_rate_pct or 0) - 7.5) < 0.001
                    and admin_branch.checkout_layout == 'steps'
                    and admin_branch.shoplazza_store_host == 'locked-store.myshoplaza.com'
                )
                allowed_ok = (
                    save_resp.status_code == 200
                    and 'data-branch-tab="orders"' in save_resp.get_data(as_text=True)
                    and 'data-branch-tab="settings"' in save_resp.get_data(as_text=True)
                    and login_resp.status_code in (200, 302)
                    and admin_branch.shipping_fee_cents == 499
                    and admin_branch.mobile_summary_default_open is True
                    and (branch_admin_cfg.get('checkout_ui') or {}).get('mobile_summary_default_open') is True
                    and admin_branch.shipping_label == 'Branch Admin Shipping'
                    and admin_branch.shipping_note == 'Branch admin note'
                    and admin_branch.free_shipping_hint == 'Branch admin add {amount}'
                    and rules and rules[0].get('label') == 'Branch Admin Free'
                    and discounts and discounts[0].get('code') == 'SAVE7'
                    and admin_branch.exit_offer_enabled is True
                    and admin_branch.exit_offer_title == 'Branch Title'
                    and admin_branch.meta_pixel_id == '333333333333333'
                    and admin_branch.tiktok_pixel_id == 'TTBRANCHADMIN'
                    and admin_branch.google_tag_id == 'G-BRANCHADMIN'
                    and admin_branch.google_ads_send_to == 'AW-333/branchLabel'
                )
                if protected_ok and allowed_ok:
                    audit.ok('branch admin can edit only Shoplazza operational settings')
                else:
                    audit.bug(2, 'branch admin settings boundary broken', f'protected_ok={protected_ok} allowed_ok={allowed_ok} branch={admin_branch.__dict__}')
                invalid_pixel_resp = client.post(f'/b/{branch_admin_slug}/admin', data={
                    'action': 'update_shoplazza_settings',
                    'settings_js_ready': '1',
                    'shipping_fee': '4.99',
                    'shipping_label': 'Branch Admin Shipping',
                    'shipping_rules_mode': 'visual',
                    'discount_rules_mode': 'visual',
                    'discount_source': 'local',
                    'exit_offer_enabled': '0',
                    'meta_pixel_id': '<script>alert(1)</script>',
                })
                db.session.expire_all()
                admin_branch = Branch.query.filter_by(slug=branch_admin_slug).first()
                if (
                    invalid_pixel_resp.status_code == 200
                    and '不能填写脚本代码' in invalid_pixel_resp.get_data(as_text=True)
                    and admin_branch.meta_pixel_id == '333333333333333'
                ):
                    audit.ok('branch admin rejects script-like pixel settings')
                else:
                    audit.bug(2, 'branch admin accepted unsafe pixel setting', f'pixel={admin_branch.meta_pixel_id}')
                admin_branch.shipping_rules_json = json.dumps([{'min_subtotal_cents': 8000, 'shipping_cents': 0, 'label': 'Preserve Free'}])
                admin_branch.discount_rules_json = json.dumps([{'code': 'KEEP5', 'type': 'percent', 'value': 5, 'min_subtotal_cents': 0, 'max_discount_cents': 0, 'label': 'Keep 5', 'active': True}])
                db.session.commit()
                no_js_resp = client.post(f'/b/{branch_admin_slug}/admin', data={
                    'action': 'update_shoplazza_settings',
                    'settings_js_ready': '0',
                    'shipping_fee': '6.66',
                    'shipping_label': 'No JS Save',
                    'shipping_rules_mode': 'visual',
                    'discount_rules_mode': 'visual',
                    'discount_source': 'local',
                    'exit_offer_enabled': '0',
                })
                db.session.expire_all()
                admin_branch = Branch.query.filter_by(slug=branch_admin_slug).first()
                preserved_shipping_rules = json.loads(admin_branch.shipping_rules_json or '[]')
                preserved_discount_rules = json.loads(admin_branch.discount_rules_json or '[]')
                if (
                    no_js_resp.status_code == 200
                    and admin_branch.shipping_fee_cents == 666
                    and preserved_shipping_rules
                    and preserved_shipping_rules[0].get('label') == 'Preserve Free'
                    and preserved_discount_rules
                    and preserved_discount_rules[0].get('code') == 'KEEP5'
                ):
                    audit.ok('branch admin no-JS save preserves existing rule lists')
                else:
                    audit.bug(2, 'branch admin no-JS save clears rule lists', f'shipping={admin_branch.shipping_rules_json} discounts={admin_branch.discount_rules_json}')
                trace = 'audit-funnel-trace'
                db.session.add(CheckoutScriptEvent(branch_id=admin_branch.id, event='load', detail=f'{trace} ready', href='https://locked-store.myshoplaza.com/products/audit?utm_source=facebook&fbclid=1'))
                db.session.add(CheckoutScriptEvent(branch_id=admin_branch.id, event='click_match', detail=f'{trace} checkout', href='https://locked-store.myshoplaza.com/cart?ttclid=1'))
                db.session.add(CheckoutScriptEvent(branch_id=admin_branch.id, event='cart_session_checkout', detail=f'{trace} 1', href='https://locked-store.myshoplaza.com/cart'))
                for idx in range(25):
                    db.session.add(CheckoutScriptEvent(branch_id=admin_branch.id, event='cart_session_sync', detail=f'{trace} sync-{idx}', href='https://locked-store.myshoplaza.com/cart'))
                db.session.add(CheckoutScriptEvent(branch_id=admin_branch.id, event='checkout_page_view', detail=f'{trace} session', href='https://checkout.example.test/b/audit-branch-admin/?session=funnel'))
                db.session.add(CheckoutScriptEvent(branch_id=admin_branch.id, event='payment_submit', detail=f'{trace} order', href='https://checkout.example.test/b/audit-branch-admin/?session=funnel'))
                db.session.add(CheckoutScriptEvent(branch_id=admin_branch.id, event='payment_success', detail=f'{trace} order', href='https://checkout.example.test/b/audit-branch-admin/?session=funnel'))
                db.session.add(CheckoutScriptEvent(branch_id=admin_branch.id, event='cart_session_error', detail='audit-funnel-error Failed to fetch', href='https://locked-store.myshoplaza.com/cart'))
                db.session.add(CheckoutSession(
                    token='audit-funnel-session',
                    branch_id=admin_branch.id,
                    raw_items_json='[]',
                    cart_summary_json='{}',
                    expires_at=datetime.utcnow() + timedelta(minutes=30),
                ))
                db.session.add(PaymentOrder(
                    merchant_order_id='AUDIT-FUNNEL-ORDER',
                    currency='USD',
                    amount_cents=12345,
                    base_amount_cents=12000,
                    fee_amount_cents=345,
                    branch_id=admin_branch.id,
                    status='SUCCEEDED',
                    provider_code='hitoppay',
                    card_last4='4242',
                    customer_name='Funnel Customer',
                ))
                db.session.commit()
                funnel_resp = client.get(f'/b/{branch_admin_slug}/admin?tab=funnel&funnel_hours=24')
                funnel_html = funnel_resp.get_data(as_text=True)
                from branch_admin import _branch_funnel_data
                funnel_data = _branch_funnel_data(admin_branch, 24)
                if (
                    funnel_resp.status_code == 200
                    and '转化漏斗' in funnel_html
                    and '按客户路径去重' in funnel_html
                    and 'Checkout 点击' in funnel_html
                    and '最近客户路径' in funnel_html
                    and 'audit-funnel-trace' in funnel_html
                    and 'data-branch-tab="funnel"' in funnel_html
                    and 'TikTok WebView' in funnel_html
                    and next((s for s in funnel_data.get('steps', []) if s.get('key') == 'cart'), {}).get('count') == 1
                ):
                    audit.ok('branch admin renders professional Shoplazza funnel dashboard')
                else:
                    audit.bug(2, 'branch admin funnel dashboard missing expected data', f'status={funnel_resp.status_code} body={funnel_html[:500]}')
            finally:
                admin_branch = Branch.query.filter_by(slug=branch_admin_slug).first()
                if admin_branch:
                    CheckoutScriptEvent.query.filter_by(branch_id=admin_branch.id).delete(synchronize_session=False)
                    CheckoutSession.query.filter_by(branch_id=admin_branch.id).delete(synchronize_session=False)
                    PaymentOrder.query.filter_by(branch_id=admin_branch.id).delete(synchronize_session=False)
                    db.session.delete(admin_branch)
                    db.session.commit()
            client.get(
                f'/api/v1/checkout/script-event?branch={BRANCH}&event=load&detail=audit&href=https://audit/cart',
            )
            record_checkout_script_event(branch.id, 'intercept', 'audit', 'https://audit/cart')
            record_checkout_script_event(branch.id, 'session_ok', 'audit', 'https://audit/cart')
            record_checkout_script_event(branch.id, 'checkout_page_recover', 'audit', 'https://audit/checkout')
            record_checkout_script_event(branch.id, 'redirect_stalled', 'audit', 'https://audit/cart')
            record_checkout_script_event(branch.id, 'redirect_slow', 'audit session_redirect_proxy env=safari', 'https://audit/cart')
            record_checkout_script_event(branch.id, 'cart_session_error', 'audit-dedupe cart session timeout env=chrome', 'https://audit/products/a')
            record_checkout_script_event(branch.id, 'cart_session_error', 'audit-dedupe Load failed env=chrome', 'https://audit/products/a?st=1')
            stats = script_event_stats(branch.id, hours=24)
            if stats.get('intercepts', 0) >= 1 and stats.get('leaks', 0) >= 1:
                audit.ok('script event stats aggregate intercepts and leaks')
            else:
                audit.bug(3, 'script event stats missing', f'stats={stats}')
            if stats.get('session_ready', 0) >= 1 and stats.get('successes', 0) == 0:
                audit.ok('script event stats do not count session_ok as redirect success')
            else:
                audit.bug(3, 'script event stats count session_ok as success', f'stats={stats}')
            if stats.get('errors', 0) >= 1:
                audit.ok('script event stats count stalled redirects as errors')
            else:
                audit.bug(3, 'script event stats miss stalled redirect errors', f'stats={stats}')
            if stats.get('slow_redirects', 0) == 1 and not any(name == 'redirect_slow' for name, _ in stats.get('error_events', [])):
                audit.ok('script event stats keep slow redirects out of errors')
            else:
                audit.bug(3, 'script event stats misclassify slow redirects', f'stats={stats}')
            deduped_cart_errors = CheckoutScriptEvent.query.filter_by(
                branch_id=branch.id,
                event='cart_session_error',
            ).filter(CheckoutScriptEvent.detail.like('audit-dedupe%')).count()
            if deduped_cart_errors == 1:
                audit.ok('script event recorder dedupes repeated cart session errors')
            else:
                audit.bug(3, 'script event recorder stores duplicate cart session errors', f'count={deduped_cart_errors}')
            CheckoutScriptEvent.query.filter_by(branch_id=branch.id).delete(synchronize_session=False)
            db.session.commit()
        else:
            audit.bug(3, 'audit branch missing for script stats', BRANCH)

    # normalizeItem must require variant_id from official cart line shape
    samples = [
        ({'id': 'line-only', 'product_id': 'p1', 'quantity': 2}, False),
        ({'variant_id': 'v1', 'product_id': 'p1', 'quantity': 2}, True),
        ({'variant_id': 'v1', 'product_handle': 'h1', 'quantity': 1}, True),
    ]
    # Simulate normalizeCart filtering: items without variant_id should not enter server normalize
    for raw, should_keep in samples:
        norm = _normalize_cart_session_items([{
            'product_id': raw.get('product_id'),
            'variant_id': raw.get('variant_id'),
            'product_handle': raw.get('product_handle'),
            'qty': raw.get('quantity'),
            'id': raw.get('id'),
        }])
        kept = len(norm) == 1
        if kept == should_keep:
            audit.ok(f"normalize keeps variant_id-only items correctly for {raw}")
        else:
            audit.bug(3, 'normalize accepts line id', f'raw={raw} norm={norm}')

    # Dead code check removed: mutations now only re-read official cart API

    if "params.get('id')" in js and "variant_id" in js.split("params.get('id')")[0][-80:]:
        audit.bug(3, 'parseBodyItems treats form id as variant_id', 'legacy add-to-cart forms may send line id as id field')
    else:
        audit.ok('parseBodyItems no longer uses generic id as variant_id')

    # Official cart line_items often use variant_id field - verify normalizeItem reads it
    if "pick(item, 'variant_id', 'variantId', 'variantID')" in js:
        audit.ok('script reads variant_id from line items')
    else:
        audit.bug(3, 'script missing variant_id pick', '')

    if "pick(item, 'total_price', 'totalPrice')" in js:
        audit.ok('script reads cart/create line item total_price')
    else:
        audit.bug(3, 'script missing cart/create total_price alias', '')

    if (
        'function formatCardNumberValue' in checkout_js
        and "parts.join(' ')" in checkout_js
        and "const cardNumber = digits(fieldValue('card'))" in checkout_js
        and "cvv.maxLength = 4" in checkout_js
        and 'id="phone" autocomplete="tel" placeholder="+1 555 555 0100" required' in checkout_js
    ):
        audit.ok('checkout card inputs format display while submitting digits only')
    else:
        audit.bug(3, 'checkout card input formatting incomplete', '')

    if (
        "'submit_match'," in monitor_js
        and "'form_submit_match'," in monitor_js
        and "'document_submit_match'," in monitor_js
    ):
        audit.ok('script monitor counts native form submit intercepts')
    else:
        audit.bug(3, 'script monitor misses native form submit intercepts', '')

    frontend_country_codes = set(re.findall(r"\['([A-Z]{2})',\s*'[^']+'\]", checkout_js))
    backend_country_codes = set(shoplazza_client.SHOPLAZZA_DIAL_CODES.keys())
    missing_dial_codes = sorted(frontend_country_codes - backend_country_codes)
    if not missing_dial_codes:
        audit.ok('Shoplazza phone dial map covers checkout country picker')
    else:
        audit.bug(3, 'checkout country missing Shoplazza phone dial code', f'missing={missing_dial_codes}')

    # merge duplicate keys in replace incoming
    dup = _normalize_cart_session_items([
        {'product_id': 'p1', 'variant_id': 'v1', 'qty': 2},
        {'product_id': 'p1', 'variant_id': 'v1', 'qty': 3},
    ])
    if len(dup) == 1 and dup[0]['qty'] == 3:
        audit.ok('duplicate variant in replace payload uses last qty')
    else:
        audit.bug(3, 'replace payload duplicates wrong qty', f'got {dup}')

    cart_create_norm = _normalize_cart_session_items([{
        'product_id': 'e0854d57-4da2-4538-b7bf-d24dfefa884f',
        'variant_id': '2f193d62-ab46-49c3-b415-77b3bb895ca5',
        'product_handle': '2',
        'product_title': '2',
        'variant_title': 'long',
        'quantity': 1,
        'price': '111.00',
        'total_price': '111.00',
        'currency_code': 'USD',
    }])
    cart_create_item = cart_create_norm[0] if cart_create_norm else {}
    if (
        cart_create_item.get('product_handle') == '2'
        and cart_create_item.get('name') == '2'
        and cart_create_item.get('variant') == 'long'
        and cart_create_item.get('line_cents') == 11100
        and cart_create_item.get('currency') == 'USD'
    ):
        audit.ok('server normalizes Shoplazza cart/create line_items shape')
    else:
        audit.bug(3, 'server misses cart/create line_items fields', f'got={cart_create_norm}')

    official_cart_norm = _normalize_cart_session_items([{
        'product_id': 'b1ab6324-ae4f-4cca-907e-18af16839447',
        'variant_id': '4a3d825c-2fac-4f72-a68b-b8604b0935c4',
        'product_handle': 'sale-squared-sunglasses',
        'product_title': 'Sale Squared Sunglasses',
        'variant_title': 'pink',
        'quantity': '1',
        'price': '205.2',
        'compare_at_price': '228',
        'line_price': '205.20',
        'original_line_price': 228,
        'final_line_price': '205.20',
        'final_price': '205.20',
        'currency': 'USD',
    }])
    official_cart_item = official_cart_norm[0] if official_cart_norm else {}
    if official_cart_item.get('price_cents') == 20520 and official_cart_item.get('line_cents') == 20520 and official_cart_item.get('original_line_cents') == 22800:
        audit.ok('server treats Shoplazza official cart money fields as decimal amounts')
    else:
        audit.bug(3, 'server misreads Shoplazza official cart money fields', f'got={official_cart_norm}')

    # Store cart price hierarchy: catalog MSRP 125, current price 62, cart/volume discount 58.90.
    # Checkout should display 62 -> 58.90, not 125 -> 62.
    with patch.object(shoplazza_client, 'fetch_cart_summary', side_effect=fake_catalog_fetch):
        r = client.post('/api/v1/shoplazza/cart-session', json={
            'branch': BRANCH,
            'items': [{
                'product_id': 'p-price',
                'variant_id': 'v-price',
                'qty': 1,
                'price_cents': 6200,
                'line_cents': 5890,
                'original_line_cents': 6200,
                'discount_cents': 310,
            }],
            'mode': 'replace',
        })
        token = (r.get_json() or {}).get('cart_session_id')
        r = client.post('/api/v1/checkout/session', json={'branch': BRANCH, 'cart_session_id': token})
        cart = (r.get_json() or {}).get('cart') or {}
        item = (cart.get('items') or [{}])[0]
        if (
            r.status_code == 200
            and item.get('original_line_cents') == 6200
            and item.get('line_cents') == 5890
            and cart.get('original_subtotal_cents') == 6200
            and cart.get('subtotal_cents') == 5890
        ):
            audit.ok('cart volume discount uses current price as compare price')
        else:
            audit.bug(3, 'cart volume discount price hierarchy wrong', f'status={r.status_code} cart={cart}')
        cleanup({'cart': token, 'checkout': (r.get_json() or {}).get('session_id')})

    # Human shipping flow: base shipping should apply below free-shipping threshold.
    with app.app_context():
        branch = Branch.query.filter_by(slug=BRANCH).first()
        old_shipping_fee = branch.shipping_fee_cents
        old_shipping_label = branch.shipping_label
        old_shipping_rules = branch.shipping_rules_json
        branch.shipping_fee_cents = 999
        branch.shipping_label = 'Standard Shipping'
        branch.shipping_rules_json = json.dumps([
            {'min_subtotal_cents': 10000, 'shipping_cents': 0, 'label': 'Free Shipping'},
        ])
        db.session.commit()
    try:
        with app.app_context():
            branch = Branch.query.filter_by(slug=BRANCH).first()
            low = shoplazza_client.resolve_shipping(branch, 2500)
            high = shoplazza_client.resolve_shipping(branch, 12500)
        if int(low.get('amount_cents') or 0) == 999 and int(high.get('amount_cents') if high.get('amount_cents') is not None else -1) == 0:
            audit.ok('shipping threshold charges below minimum and frees above')
        else:
            audit.bug(3, 'shipping threshold misapplied', f'low={low} high={high}')
    finally:
        with app.app_context():
            branch = Branch.query.filter_by(slug=BRANCH).first()
            branch.shipping_fee_cents = old_shipping_fee
            branch.shipping_label = old_shipping_label
            branch.shipping_rules_json = old_shipping_rules
            db.session.commit()
    try:
        shoplazza_client.parse_shoplazza_form({
            'shipping_fee': '0',
            'shipping_label': 'Standard Shipping',
            'shipping_rules_mode': 'visual',
            'shipping_min_subtotal[]': ['100'],
            'shipping_amount[]': ['0'],
            'shipping_rule_label[]': ['Free Shipping'],
        })
        audit.bug(3, 'shipping config allows accidental free shipping below threshold', 'fixed shipping 0 + min>0 free rule')
    except ValueError as exc:
        if '未满门槛也会免邮' in str(exc):
            audit.ok('shipping config rejects accidental free shipping below threshold')
        else:
            audit.bug(3, 'shipping config rejected with unclear error', str(exc))


def round4(audit: Audit, client):
    """H5/App API: signed product-price sessions."""
    print('\n=== ROUND 4: H5 App API signed product-price session ===')
    with app.app_context():
        old = Branch.query.filter_by(slug=H5_BRANCH).first()
        if old:
            H5PaymentSession.query.filter_by(branch_id=old.id).delete(synchronize_session=False)
            PaymentOrder.query.filter_by(branch_id=old.id).delete(synchronize_session=False)
            db.session.delete(old)
            db.session.commit()
        branch = create_branch(H5_BRANCH, 'Audit H5 App', 'audit-password', 0, branch_type='h5_app')
        app_id = branch.h5_app_id
        secret = get_h5_app_secret(branch)

    payload = {
        'external_order_id': 'H5-AUDIT-001',
        'amount_cents': 1285,
        'currency': 'USD',
        'items': [
            {'title': 'H5 Product A', 'sku': 'A', 'quantity': 4, 'unit_amount_cents': 300, 'original_unit_amount_cents': 350},
            {'title': 'H5 Product B', 'sku': 'B', 'quantity': 1, 'line_amount_cents': 85},
        ],
        'customer': {'email': 'h5@example.com'},
        'metadata': {'source': 'audit'},
    }

    def post_h5(body):
        raw_body = json.dumps(body, separators=(',', ':')).encode('utf-8')
        signed_headers = sign_h5(secret, raw_body)
        signed_headers['X-App-Id'] = app_id
        return client.post('/api/v1/h5/payment-sessions', data=raw_body, headers=signed_headers)

    raw = json.dumps(payload, separators=(',', ':')).encode('utf-8')
    headers = sign_h5(secret, raw)
    headers['X-App-Id'] = app_id
    r = client.post('/api/v1/h5/payment-sessions', data=raw, headers=headers)
    d = r.get_json() or {}
    if r.status_code == 201 and d.get('amount_cents') == 1285 and len(d.get('items') or []) == 2 and 'h5_session=' in (d.get('pay_url') or ''):
        audit.ok('H5 API creates signed product-price session')
    else:
        audit.bug(4, 'H5 session create failed', f'status={r.status_code} body={d}')

    retry_headers = sign_h5(secret, raw)
    retry_headers['X-App-Id'] = app_id
    r2 = client.post('/api/v1/h5/payment-sessions', data=raw, headers=retry_headers)
    d2 = r2.get_json() or {}
    if r2.status_code == 200 and d2.get('session_id') == d.get('session_id'):
        audit.ok('H5 API is idempotent for identical external_order_id payload')
    else:
        audit.bug(4, 'H5 idempotency failed', f'status={r2.status_code} body={d2}')

    bad_payload = dict(payload)
    bad_payload['amount_cents'] = 1286
    bad_raw = json.dumps(bad_payload, separators=(',', ':')).encode('utf-8')
    bad_headers = sign_h5(secret, bad_raw)
    bad_headers['X-App-Id'] = app_id
    r = client.post('/api/v1/h5/payment-sessions', data=bad_raw, headers=bad_headers)
    if r.status_code == 400:
        audit.ok('H5 API rejects item total mismatch')
    else:
        audit.bug(4, 'H5 accepted mismatched item total', f'status={r.status_code} body={r.get_json()}')

    tampered = dict(payload)
    tampered['items'] = [dict(payload['items'][0], title='Changed product name'), payload['items'][1]]
    tampered_raw = json.dumps(tampered, separators=(',', ':')).encode('utf-8')
    tampered_headers = sign_h5(secret, tampered_raw)
    tampered_headers['X-App-Id'] = app_id
    r = client.post('/api/v1/h5/payment-sessions', data=tampered_raw, headers=tampered_headers)
    if r.status_code == 409:
        audit.ok('H5 API rejects duplicate external_order_id with changed items')
    else:
        audit.bug(4, 'H5 accepted changed items on duplicate order', f'status={r.status_code} body={r.get_json()}')

    bad_image = dict(payload)
    bad_image['external_order_id'] = 'H5-AUDIT-BAD-IMAGE'
    bad_image['items'] = [dict(payload['items'][0], image_url='javascript:alert(1)'), payload['items'][1]]
    r = post_h5(bad_image)
    if r.status_code == 400:
        audit.ok('H5 API rejects unsafe item image URL')
    else:
        audit.bug(4, 'H5 accepted unsafe image URL', f'status={r.status_code} body={r.get_json()}')

    bad_original = dict(payload)
    bad_original['external_order_id'] = 'H5-AUDIT-BAD-ORIGINAL'
    bad_original['items'] = [dict(payload['items'][0], original_unit_amount_cents=200), payload['items'][1]]
    r = post_h5(bad_original)
    if r.status_code == 400:
        audit.ok('H5 API rejects original price below current price')
    else:
        audit.bug(4, 'H5 accepted original price below current', f'status={r.status_code} body={r.get_json()}')

    bad_customer = dict(payload)
    bad_customer['external_order_id'] = 'H5-AUDIT-BAD-CUSTOMER'
    bad_customer['customer'] = ['not-object']
    r = post_h5(bad_customer)
    if r.status_code == 400:
        audit.ok('H5 API rejects non-object customer')
    else:
        audit.bug(4, 'H5 accepted non-object customer', f'status={r.status_code} body={r.get_json()}')

    try:
        _normalize_h5_items([{'title': 'Bool Amount', 'quantity': 1, 'unit_amount_cents': True}], 1)
        audit.bug(4, 'H5 accepts boolean amount', 'bool is int subclass and should be rejected')
    except ValueError:
        audit.ok('H5 amount parser rejects boolean amount')

    status_headers = sign_h5(secret, b'')
    status_headers['X-App-Id'] = app_id
    r = client.get('/api/v1/h5/orders/H5-AUDIT-001', headers=status_headers)
    status_body = r.get_json() or {}
    if r.status_code == 200 and status_body.get('session_id') == d.get('session_id'):
        audit.ok('H5 API signed order status query works')
    else:
        audit.bug(4, 'H5 status query failed', f'status={r.status_code} body={status_body}')

    pay_payload = {
        'branch_slug': H5_BRANCH,
        'h5_session_id': d.get('session_id'),
        'external_order_id': 'H5-AUDIT-001',
        'external_source': 'h5_app',
        'order': {
            'merchant_order_id': 'CLIENT-TAMPERED',
            'payment_amount': {'value': 1, 'currency': 'USD'},
            'payment_method': {
                'payment_data': {
                    'card_number': '4000000000000002',
                    'cvv': '123',
                    'expiry_month': '12',
                    'expiry_year': '30',
                    'card_holder_name': {'first_name': 'H5', 'last_name': 'User'},
                    'billing_address': {
                        'address1': '1 Main', 'city': 'NY', 'state': 'NY', 'country': 'US', 'zip_code': '10001',
                    },
                }
            },
            'shipping': {
                'shipping_name': {'first_name': 'H5', 'last_name': 'User'},
                'shipping_address': {
                    'address1': '1 Main', 'city': 'NY', 'state': 'NY', 'country': 'US', 'zip_code': '10001',
                },
                'email': 'h5@example.com',
            },
        },
    }
    r1 = client.post('/api/v1/payment', json=pay_payload)
    r2 = client.post('/api/v1/payment', json=pay_payload)
    body2 = r2.get_data(as_text=True)
    if 'UNIQUE constraint failed' not in body2 and 'duplicate' not in body2.lower():
        audit.ok('H5 failed payment attempt can be retried without duplicate merchant order crash')
    else:
        audit.bug(4, 'H5 failed retry hits duplicate merchant order', f'first={r1.status_code} second={r2.status_code} body={body2[:200]}')


def round5(audit: Audit, client):
    """Pricing authority: cart snapshot total must drive line display prices too."""
    print('\n=== ROUND 5: Shoplazza snapshot line-price allocation ===')
    with app.app_context():
        branch = Branch.query.filter_by(slug=BRANCH).first()
        if not branch:
            audit.bug(5, 'audit branch missing', '')
            return
        from shoplazza_client import set_branch_access_token
        branch.shoplazza_store_host = 'audit.myshoplaza.com'
        set_branch_access_token(branch, 'audit-token')
        db.session.commit()

    def fake_product_api(branch, path):
        if path == '/products?ids=p-ss&per_page=1':
            return {'data': {'products': [{'id': 'p-ss', 'title': 'SS-31', 'variants': [{'id': 'v-ss', 'price': '85.00', 'compare_at_price': '170.00', 'title': '5mg*10vials'}]}]}}
        if path == '/products?ids=p-snap&per_page=1':
            return {'data': {'products': [{'id': 'p-snap', 'title': 'SNAP-8', 'variants': [{'id': 'v-snap', 'price': '62.00', 'compare_at_price': '125.00', 'title': '10mg*10vials'}]}]}}
        raise ValueError(f'unexpected product lookup {path}')

    with patch.object(shoplazza_client, '_api_get', side_effect=fake_product_api):
        with app.app_context():
            branch = Branch.query.filter_by(slug=BRANCH).first()
            summary = shoplazza_client.fetch_cart_summary(
                branch,
                [
                    {'product_id': 'p-ss', 'variant_id': 'v-ss', 'qty': 22, 'line_cents': 187000, 'original_line_cents': 187000},
                    {'product_id': 'p-snap', 'variant_id': 'v-snap', 'qty': 50, 'line_cents': 310000, 'original_line_cents': 310000},
                ],
                {
                    'subtotal_cents': 347900,
                    'original_subtotal_cents': 999000,
                    'total_discount_cents': 651100,
                    'currency': 'USD',
                },
            )
    items = summary.get('items') or []
    line_totals = [item.get('line_cents') for item in items]
    original_lines = [item.get('original_line_cents') for item in items]
    if (
        summary.get('subtotal_cents') == 347900
        and summary.get('original_subtotal_cents') == 497000
        and summary.get('total_discount_cents') == 149100
        and summary.get('store_discount_cents') == 149100
        and sum(line_totals) == 347900
        and line_totals == [130900, 217000]
        and original_lines == [187000, 310000]
    ):
        audit.ok('cart snapshot total is proportionally allocated to line display prices')
    else:
        audit.bug(5, 'snapshot line allocation wrong', f'summary={summary}')

    def fake_mismatched_product_api(branch, path):
        if path == '/products?ids=wrong-product&per_page=1':
            return {'data': {'products': [{'id': 'wrong-product', 'title': 'Wrong Product', 'variants': [{'id': 'other-variant', 'price': '1.00'}]}]}}
        if path == '/products?handles=real-handle&per_page=1':
            return {'data': {'products': [{'id': 'real-product', 'handle': 'real-handle', 'title': 'Real Product', 'variants': {'items': [{'variant_id': 'real-variant', 'price': '19.99', 'title': 'Default'}]}}]}}
        raise ValueError(f'unexpected product lookup {path}')

    with patch.object(shoplazza_client, '_api_get', side_effect=fake_mismatched_product_api):
        with app.app_context():
            branch = Branch.query.filter_by(slug=BRANCH).first()
            summary = shoplazza_client.fetch_cart_summary(
                branch,
                [{'product_id': 'wrong-product', 'product_handle': 'real-handle', 'variant_id': 'real-variant', 'qty': 1}],
            )
    item = (summary.get('items') or [{}])[0]
    if item.get('product_id') == 'real-product' and item.get('variant_id') == 'real-variant' and item.get('line_cents') == 1999:
        audit.ok('cart summary recovers when line item product_id does not contain variant')
    else:
        audit.bug(5, 'variant/product mismatch recovery failed', f'summary={summary}')


def round6(audit: Audit):
    """Payment provider compatibility: Hitoppay adapter + branch deletion."""
    print('\n=== ROUND 6: Provider compatibility + branch deletion ===')

    captured = {}

    class FakeHitoppayResponse:
        status_code = 204

        def json(self):
            return {
                'order_status': 2,
                'code': 204,
                'msg': '3d',
                'trade_no': 'F-AUDIT-HITOPPAY',
                'redirectUrl': 'https://3ds.example.test/auth',
            }

    def fake_hitoppay_post(url, files=None, timeout=None):
        captured['url'] = url
        captured['files'] = {k: v[1] for k, v in (files or {}).items()}
        captured['timeout'] = timeout
        return FakeHitoppayResponse()

    hitoppay_payload = {
        'env': {'client_ip': '1.2.3.4', 'browser_info': {'user_agent': 'AuditUA/1.0'}},
        'redirect_url': 'https://checkout.example.test/payment-return',
        'order': {
            'merchant_order_id': 'HITOPPAY-AUDIT-001',
            'payment_amount': {'value': 2031, 'currency': 'USD'},
            'payment_method': {
                'payment_data': {
                    'card_number': '4111111111111111',
                    'cvv': '123',
                    'expiry_month': '10',
                    'expiry_year': '28',
                    'card_holder_name': {'first_name': 'Hitop', 'last_name': 'User'},
                    'billing_address': {
                        'address1': '1 Main',
                        'city': 'San Jose',
                        'state': 'California',
                        'country': 'US',
                        'zip_code': '95131',
                    },
                }
            },
            'shipping': {
                'email': 'hitop@example.com',
                'phone': '154512311',
            },
        },
    }
    with patch('requests.post', side_effect=fake_hitoppay_post):
        result = HitoppayProvider().charge(
            hitoppay_payload,
            PaymentProviderCredentials(username='audit-user', mdkey='audit-key'),
            {
                'host': 'checkout.example.test',
                'public_base_url': 'https://checkout.example.test',
                'items': [{'title': 'Audit Product', 'quantity': 1, 'unit_amount_cents': 2031, 'sku': 'SKU1'}],
            },
        )
    result_node = (result.get('data') or {}).get('result') or {}
    request_snapshot = result.get('provider_request_snapshot') or {}
    if (
        result_node.get('result_code') == 'THREEDS_REQUIRED'
        and result_node.get('payment_id') == 'F-AUDIT-HITOPPAY'
        and ((result_node.get('next_action') or {}).get('redirect_url') or '').startswith('https://3ds.')
        and captured.get('files', {}).get('amount') == '20.31'
        and captured.get('files', {}).get('username') == 'audit-user'
        and captured.get('files', {}).get('mdkey') == 'audit-key'
        and captured.get('files', {}).get('card') == '4111111111111111'
        and captured.get('files', {}).get('telephone') == '154512311'
        and captured.get('files', {}).get('zone') == 'California'
        and request_snapshot.get('host') == 'checkout.example.test'
        and request_snapshot.get('card_bin') == '411111'
        and request_snapshot.get('card_last4') == '1111'
        and request_snapshot.get('cvv_present') is True
        and request_snapshot.get('cvv_length') == 3
        and request_snapshot.get('mdkey_fingerprint')
        and 'card' not in request_snapshot
        and 'security_code' not in request_snapshot
        and 'mdkey' not in request_snapshot
    ):
        audit.ok('Hitoppay adapter maps request fields and 3DS response')
    else:
        audit.bug(6, 'Hitoppay adapter mapping failed', f'result={result} captured={captured}')

    invalid_address_payload = json.loads(json.dumps(hitoppay_payload))
    invalid_address_payload['order']['payment_method']['payment_data']['country'] = 'United States'
    invalid_address_payload['order']['payment_method']['payment_data']['billing_address'] = {
        'address1': 'aowiaaada512',
        'city': 'fengh',
        'state': 'gaocheng',
        'country': 'United States',
        'zip_code': '52111',
    }
    invalid_address_payload['order']['shipping']['shipping_address'] = dict(
        invalid_address_payload['order']['payment_method']['payment_data']['billing_address']
    )
    captured_invalid_address = {}

    def fake_hitoppay_invalid_address_post(url, files=None, timeout=None):
        captured_invalid_address['files'] = {k: v[1] for k, v in (files or {}).items()}
        return FakeHitoppayResponse()

    with patch('requests.post', side_effect=fake_hitoppay_invalid_address_post):
        HitoppayProvider().charge(
            invalid_address_payload,
            PaymentProviderCredentials(username='audit-user', mdkey='audit-key'),
            {
                'host': 'checkout.example.test',
                'public_base_url': 'https://checkout.example.test',
                'items': [],
            },
        )
    if (
        captured_invalid_address.get('files', {}).get('country_code') == 'US'
        and captured_invalid_address.get('files', {}).get('zone') == 'Iowa'
        and captured_invalid_address.get('files', {}).get('zip_code') == '52111'
        and captured_invalid_address.get('files', {}).get('address') == '512 aowiaaada Street'
    ):
        audit.ok('Hitoppay adapter normalizes invalid US address fields before 3DS')
    else:
        audit.bug(6, 'Hitoppay adapter did not normalize invalid address fields', f'captured={captured_invalid_address}')

    class FakeHitoppayInvalidAddressResponse:
        status_code = 200

        def json(self):
            return {
                'code': 'T0004',
                'msg': '113029,Invalid address',
                'trade_no': 'F-AUDIT-BAD-ADDRESS',
                'redirectUrl': 'https://3ds.example.test/should-not-use',
            }

    with patch('requests.post', return_value=FakeHitoppayInvalidAddressResponse()):
        invalid_response = HitoppayProvider().charge(
            invalid_address_payload,
            PaymentProviderCredentials(username='audit-user', mdkey='audit-key'),
            {'host': 'checkout.example.test', 'public_base_url': 'https://checkout.example.test', 'items': []},
        )
    invalid_result = ((invalid_response.get('data') or {}).get('result') or {})
    if invalid_result.get('result_code') == 'FAILED' and not invalid_result.get('next_action'):
        audit.ok('Hitoppay invalid address response is not treated as 3DS')
    else:
        audit.bug(6, 'Hitoppay invalid address response still opens 3DS', f'result={invalid_response}')

    with app.app_context():
        failed_address_order = PaymentOrder(
            merchant_order_id='HITOPPAY-INVALID-ADDRESS',
            currency='USD',
            amount_cents=2031,
            status='THREEDS_REQUIRED',
            provider_code='hitoppay',
        )
        db.session.add(failed_address_order)
        db.session.commit()
    client = app.test_client()
    client.get('/payment-return?source_order_no=HITOPPAY-INVALID-ADDRESS&code=T0004&message=113029%2CInvalid%20address')
    with app.app_context():
        failed_address_order = PaymentOrder.query.filter_by(merchant_order_id='HITOPPAY-INVALID-ADDRESS').first()
        invalid_address_failed = (
            failed_address_order
            and failed_address_order.status == 'FAILED'
            and failed_address_order.result_code == 'T0004'
            and failed_address_order.requires_3ds is False
            and 'Invalid address' in (failed_address_order.result_message or '')
        )
        db.session.delete(failed_address_order)
        db.session.commit()
    if invalid_address_failed:
        audit.ok('Hitoppay invalid address callback is recorded as failed')
    else:
        audit.bug(6, 'Hitoppay invalid address callback stayed pending', '')

    delete_slug = 'delete-audit'
    with app.app_context():
        existing = Branch.query.filter_by(slug=delete_slug).first()
        if existing:
            delete_branch(existing.id)
        branch = create_branch(delete_slug, 'Delete Audit Branch', 'audit-password', 0, branch_type='standard', payment_provider_code='hitoppay')
        order = PaymentOrder(
            merchant_order_id=f'DELETE-AUDIT-{int(time.time() * 1000)}',
            currency='USD',
            amount_cents=100,
            status='FAILED',
            branch_id=branch.id,
        )
        db.session.add(order)
        db.session.add(CheckoutScriptEvent(branch_id=branch.id, event='load', detail='audit', href='https://audit/delete'))
        db.session.add(PaymentProviderCredential(provider_code='hitoppay', branch_id=branch.id, enabled=True))
        db.session.commit()
        branch_id = branch.id
        order_id = order.id
        stats = delete_branch(branch_id)
        remaining_branch = db.session.get(Branch, branch_id)
        retained_order = db.session.get(PaymentOrder, order_id)
        scoped_cred = PaymentProviderCredential.query.filter_by(branch_id=branch_id).first()
        script_events = CheckoutScriptEvent.query.filter_by(branch_id=branch_id).count()
        if (
            remaining_branch is None
            and retained_order is not None
            and retained_order.branch_id is None
            and scoped_cred is None
            and script_events == 0
            and stats.get('orders_retained') == 1
        ):
            audit.ok('branch delete removes branch config while retaining historical orders')
        else:
            audit.bug(6, 'branch delete cleanup failed', f'stats={stats} branch={remaining_branch} order_branch={getattr(retained_order, "branch_id", None)} scoped_cred={scoped_cred} events={script_events}')


def main():
    audit = Audit()
    client = app.test_client()
    ensure_audit_branch()
    try:
        with patch.object(shoplazza_client, 'fetch_cart_summary', side_effect=fake_fetch):
            round1(audit, client)
            round2(audit, client)
            round3(audit, client)
        round4(audit, client)
        round5(audit, client)
        round6(audit)
    finally:
        cleanup_audit_branch()

    print('\n=== AUDIT SUMMARY ===')
    print(f'Passed checks: {len(audit.passed)}')
    print(f'Bugs found: {len(audit.findings)}')
    for f in audit.findings:
        print(f"  R{f['round']}: {f['title']}")
    return 1 if audit.findings else 0


if __name__ == '__main__':
    sys.exit(main())
