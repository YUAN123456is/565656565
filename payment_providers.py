"""Payment provider registry.

This module keeps the checkout flows independent from any single acquirer.
New providers should implement the same small interface and register a code.
"""
import base64
import hashlib
import json
import re
import time
from decimal import Decimal, ROUND_HALF_UP
from dataclasses import dataclass
from urllib.parse import urlparse

import requests
from Crypto.Hash import SHA256
from Crypto.PublicKey import RSA
from Crypto.Signature import pkcs1_15


DEFAULT_PAYMENT_PROVIDER_CODE = 'diandianpay'
DIANDIANPAY_API_URL = 'https://api.diandianpay.com/api/v1/payment'
HITOPPAY_API_URL = 'https://hitoppaygatewayv2.com/api/client/submit'

US_STATE_CODES = {
    'AL': 'AL', 'ALABAMA': 'AL', 'AK': 'AK', 'ALASKA': 'AK', 'AZ': 'AZ', 'ARIZONA': 'AZ',
    'AR': 'AR', 'ARKANSAS': 'AR', 'CA': 'CA', 'CALIFORNIA': 'CA', 'CO': 'CO', 'COLORADO': 'CO',
    'CT': 'CT', 'CONNECTICUT': 'CT', 'DE': 'DE', 'DELAWARE': 'DE', 'FL': 'FL', 'FLORIDA': 'FL',
    'GA': 'GA', 'GEORGIA': 'GA', 'HI': 'HI', 'HAWAII': 'HI', 'ID': 'ID', 'IDAHO': 'ID',
    'IL': 'IL', 'ILLINOIS': 'IL', 'IN': 'IN', 'INDIANA': 'IN', 'IA': 'IA', 'IOWA': 'IA',
    'KS': 'KS', 'KANSAS': 'KS', 'KY': 'KY', 'KENTUCKY': 'KY', 'LA': 'LA', 'LOUISIANA': 'LA',
    'ME': 'ME', 'MAINE': 'ME', 'MD': 'MD', 'MARYLAND': 'MD', 'MA': 'MA', 'MASSACHUSETTS': 'MA',
    'MI': 'MI', 'MICHIGAN': 'MI', 'MN': 'MN', 'MINNESOTA': 'MN', 'MS': 'MS', 'MISSISSIPPI': 'MS',
    'MO': 'MO', 'MISSOURI': 'MO', 'MT': 'MT', 'MONTANA': 'MT', 'NE': 'NE', 'NEBRASKA': 'NE',
    'NV': 'NV', 'NEVADA': 'NV', 'NH': 'NH', 'NEW HAMPSHIRE': 'NH', 'NJ': 'NJ', 'NEW JERSEY': 'NJ',
    'NM': 'NM', 'NEW MEXICO': 'NM', 'NY': 'NY', 'NEW YORK': 'NY', 'NC': 'NC', 'NORTH CAROLINA': 'NC',
    'ND': 'ND', 'NORTH DAKOTA': 'ND', 'OH': 'OH', 'OHIO': 'OH', 'OK': 'OK', 'OKLAHOMA': 'OK',
    'OR': 'OR', 'OREGON': 'OR', 'PA': 'PA', 'PENNSYLVANIA': 'PA', 'RI': 'RI', 'RHODE ISLAND': 'RI',
    'SC': 'SC', 'SOUTH CAROLINA': 'SC', 'SD': 'SD', 'SOUTH DAKOTA': 'SD', 'TN': 'TN', 'TENNESSEE': 'TN',
    'TX': 'TX', 'TEXAS': 'TX', 'UT': 'UT', 'UTAH': 'UT', 'VT': 'VT', 'VERMONT': 'VT',
    'VA': 'VA', 'VIRGINIA': 'VA', 'WA': 'WA', 'WASHINGTON': 'WA', 'WV': 'WV', 'WEST VIRGINIA': 'WV',
    'WI': 'WI', 'WISCONSIN': 'WI', 'WY': 'WY', 'WYOMING': 'WY', 'DC': 'DC', 'DISTRICT OF COLUMBIA': 'DC',
}
CA_PROVINCE_CODES = {
    'AB': 'AB', 'ALBERTA': 'AB', 'BC': 'BC', 'BRITISH COLUMBIA': 'BC', 'MB': 'MB', 'MANITOBA': 'MB',
    'NB': 'NB', 'NEW BRUNSWICK': 'NB', 'NL': 'NL', 'NEWFOUNDLAND AND LABRADOR': 'NL', 'NS': 'NS',
    'NOVA SCOTIA': 'NS', 'NT': 'NT', 'NORTHWEST TERRITORIES': 'NT', 'NU': 'NU', 'NUNAVUT': 'NU',
    'ON': 'ON', 'ONTARIO': 'ON', 'PE': 'PE', 'PRINCE EDWARD ISLAND': 'PE', 'QC': 'QC', 'QUEBEC': 'QC',
    'SK': 'SK', 'SASKATCHEWAN': 'SK', 'YT': 'YT', 'YUKON': 'YT',
}
US_STATE_NAMES_BY_CODE = {
    code: name.title()
    for name, code in US_STATE_CODES.items()
    if len(name) > 2
}
CA_PROVINCE_NAMES_BY_CODE = {
    code: name.title()
    for name, code in CA_PROVINCE_CODES.items()
    if len(name) > 2
}
COUNTRY_CODE_ALIASES = {
    'UNITED STATES': 'US', 'UNITED STATES OF AMERICA': 'US', 'USA': 'US', 'U.S.': 'US', 'US': 'US',
    'CANADA': 'CA', 'CA': 'CA',
    'UNITED KINGDOM': 'GB', 'GREAT BRITAIN': 'GB', 'UK': 'GB', 'GB': 'GB', 'ENGLAND': 'GB',
    'AUSTRALIA': 'AU', 'AU': 'AU',
    'GERMANY': 'DE', 'DEUTSCHLAND': 'DE', 'DE': 'DE',
    'FRANCE': 'FR', 'FR': 'FR',
    'ITALY': 'IT', 'IT': 'IT',
    'SPAIN': 'ES', 'ES': 'ES',
    'NETHERLANDS': 'NL', 'NL': 'NL',
    'CHINA': 'CN', 'CN': 'CN',
}


class PaymentProviderError(ValueError):
    """Raised when provider configuration or routing is invalid."""


@dataclass(frozen=True)
class PaymentProviderCredentials:
    merchant_id: str = ''
    merchant_secret: str = ''
    private_key: str = ''
    platform_public_key: str = ''
    username: str = ''
    mdkey: str = ''
    api_base_url: str = ''

    @classmethod
    def from_dict(cls, data):
        data = data or {}
        return cls(
            merchant_id=data.get('merchant_id', '') or '',
            merchant_secret=data.get('merchant_secret', '') or '',
            private_key=data.get('private_key', '') or '',
            platform_public_key=data.get('platform_public_key', '') or '',
            username=data.get('username', '') or data.get('merchant_id', '') or '',
            mdkey=data.get('mdkey', '') or data.get('merchant_secret', '') or '',
            api_base_url=data.get('api_base_url', '') or '',
        )


class PaymentProvider:
    code = ''
    name = ''
    credential_fields = ()

    def validate_credentials(self, credentials: PaymentProviderCredentials):
        raise NotImplementedError

    def charge(self, payload: dict, credentials: PaymentProviderCredentials, context: dict | None = None) -> dict:
        raise NotImplementedError


def generate_diandianpay_signature(merchant_id, timestamp, timezone, request_body_str, private_key_str):
    """Generate the RSA signature expected by DiandianPay."""
    if not private_key_str:
        raise ValueError("Private key not configured")

    data_to_sign = f"{merchant_id}.{timestamp}.{timezone}.{request_body_str}"
    private_key_formatted = private_key_str

    if '\\n' in private_key_formatted:
        private_key_formatted = private_key_formatted.replace('\\n', '\n')

    if '\n' not in private_key_formatted:
        if '-----BEGIN RSA PRIVATE KEY-----' in private_key_formatted:
            header = '-----BEGIN RSA PRIVATE KEY-----'
            footer = '-----END RSA PRIVATE KEY-----'
        elif '-----BEGIN PRIVATE KEY-----' in private_key_formatted:
            header = '-----BEGIN PRIVATE KEY-----'
            footer = '-----END PRIVATE KEY-----'
        else:
            raise ValueError("Unsupported private key format")

        body = private_key_formatted.replace(header, '').replace(footer, '').replace(' ', '')
        lines = [header]
        for i in range(0, len(body), 64):
            lines.append(body[i:i + 64])
        lines.append(footer)
        private_key_formatted = '\n'.join(lines)

    private_key = RSA.import_key(private_key_formatted)
    data_hash = SHA256.new(data_to_sign.encode())
    signature = pkcs1_15.new(private_key).sign(data_hash)
    return base64.b64encode(signature).decode('utf-8')


class DiandianPayProvider(PaymentProvider):
    code = 'diandianpay'
    name = 'DiandianPay'
    credential_fields = (
        {
            'name': 'merchant_id',
            'label': '商户ID',
            'type': 'text',
            'required': True,
            'placeholder': 'acct_xxxxxxxxxxxxx',
        },
        {
            'name': 'merchant_secret',
            'label': '商户密钥',
            'type': 'text',
            'required': False,
            'placeholder': '可选，按四方要求填写',
        },
        {
            'name': 'private_key',
            'label': '商户 RSA 私钥',
            'type': 'textarea',
            'required': True,
            'placeholder': '支持 PEM 格式或纯 base64',
        },
        {
            'name': 'platform_public_key',
            'label': '平台公钥',
            'type': 'textarea',
            'required': False,
            'placeholder': '可选，按四方要求填写',
        },
    )

    def validate_credentials(self, credentials: PaymentProviderCredentials):
        if not credentials.merchant_id or not credentials.private_key:
            raise PaymentProviderError('Missing payment gateway credentials')

    def charge(self, payload: dict, credentials: PaymentProviderCredentials, context: dict | None = None) -> dict:
        self.validate_credentials(credentials)

        payload = dict(payload or {})
        payload['merchant_id'] = credentials.merchant_id
        payload_json = json.dumps(payload, separators=(',', ':'), ensure_ascii=False)

        timestamp = str(int(time.time() * 1000))
        timezone = 'Asia/Shanghai'
        signature = generate_diandianpay_signature(
            credentials.merchant_id,
            timestamp,
            timezone,
            payload_json,
            credentials.private_key,
        )

        headers = {
            'Content-Type': 'application/json; charset=UTF-8',
            'signature': signature,
            'timestamp': timestamp,
            'timezone': timezone,
        }

        print(f"Payment API Request - Provider: {self.code}, Order: {payload.get('order', {}).get('merchant_order_id', 'N/A')}")

        try:
            response = requests.post(
                DIANDIANPAY_API_URL,
                data=payload_json.encode('utf-8'),
                headers=headers,
                timeout=30,
            )
            print(f"API Response - Provider: {self.code}, Status: {response.status_code}")

            if response.status_code == 200:
                return response.json()

            try:
                error_data = response.json()
                print(f"API Error Response: {json.dumps(error_data, indent=2, ensure_ascii=False)}")
                return error_data
            except Exception as exc:
                print(f"Failed to parse error response: {exc}")
                return {
                    'error': {
                        'code': response.status_code,
                        'message': 'Payment processing failed',
                    }
                }
        except requests.exceptions.RequestException as exc:
            print(f"API Connection Error: {type(exc).__name__}")
            return {
                'error': {
                    'code': 'REQUEST_FAILED',
                    'message': 'Failed to connect to payment gateway',
                }
            }


def _amount_cents_to_decimal_string(value) -> str:
    cents = Decimal(int(value or 0))
    amount = (cents / Decimal(100)).quantize(Decimal('0.01'), rounding=ROUND_HALF_UP)
    return format(amount, 'f')


def _first_nonempty(*values, default=''):
    for value in values:
        if value is not None and str(value).strip():
            return str(value).strip()
    return default


def _split_name(full_name: str) -> tuple[str, str]:
    parts = (full_name or '').strip().split()
    if not parts:
        return '', ''
    if len(parts) == 1:
        return parts[0], 'Customer'
    return parts[0], ' '.join(parts[1:])


def _ascii_gateway_text(value: str, default: str, max_len: int = 80) -> str:
    text = str(value or '').replace('\u3000', ' ')
    text = re.sub(r'[^A-Za-z0-9 #.,\'/\-]', ' ', text)
    text = re.sub(r'\s+', ' ', text).strip(" ,.-'")
    return (text or default)[:max_len]


def _normalize_gateway_street(value: str) -> str:
    text = _ascii_gateway_text(value, '', 120)
    compact_match = re.match(r'^([A-Za-z][A-Za-z ]{2,}?)(\d{1,6})$', text)
    if compact_match:
        text = f"{compact_match.group(2)} {compact_match.group(1).strip()} Street"
    if not re.search(r'\d', text):
        text = f'1 {text or "Main"}'
    if not re.search(r'\b(st|street|rd|road|ave|avenue|blvd|boulevard|dr|drive|ln|lane|way|ct|court|pl|place)\b', text, re.IGNORECASE):
        text = f'{text} Street'
    return _ascii_gateway_text(text, '1 Main Street', 120)


def _normalize_gateway_country(value: str) -> str:
    raw = re.sub(r'\s+', ' ', str(value or '').strip()).upper().replace('_', ' ')
    if raw in COUNTRY_CODE_ALIASES:
        return COUNTRY_CODE_ALIASES[raw]
    compact = re.sub(r'[^A-Z]', '', raw)
    if len(compact) == 2:
        return compact
    return COUNTRY_CODE_ALIASES.get(compact, 'US')


def _normalize_gateway_zone(country_code: str, zone: str) -> str:
    raw = re.sub(r'\s+', ' ', str(zone or '').strip()).upper().replace('.', '')
    if country_code == 'US':
        code = US_STATE_CODES.get(raw) or US_STATE_CODES.get(re.sub(r'[^A-Z ]', '', raw)) or ''
        return US_STATE_NAMES_BY_CODE.get(code, '') if code else ''
    if country_code == 'CA':
        code = CA_PROVINCE_CODES.get(raw) or CA_PROVINCE_CODES.get(re.sub(r'[^A-Z ]', '', raw)) or ''
        return CA_PROVINCE_NAMES_BY_CODE.get(code, '') if code else ''
    return _ascii_gateway_text(raw, 'NA', 40)


def _infer_us_state_from_zip(zip_code: str) -> str:
    match = re.search(r'\d{5}', str(zip_code or ''))
    if not match:
        return ''
    value = int(match.group(0)[:3])
    ranges = (
        ('AL', 350, 369), ('AK', 995, 999), ('AZ', 850, 865), ('AR', 716, 729),
        ('CA', 900, 961), ('CO', 800, 816), ('CT', 60, 69), ('DE', 197, 199),
        ('FL', 320, 349), ('GA', 300, 319), ('GA', 398, 399), ('HI', 967, 968),
        ('IA', 500, 528), ('ID', 832, 838), ('IL', 600, 629), ('IN', 460, 479),
        ('KS', 660, 679), ('KY', 400, 427), ('LA', 700, 714), ('MA', 10, 27),
        ('MD', 206, 219), ('ME', 39, 49), ('MI', 480, 499), ('MN', 550, 567),
        ('MO', 630, 658), ('MS', 386, 397), ('MT', 590, 599), ('NC', 270, 289),
        ('ND', 580, 588), ('NE', 680, 693), ('NH', 30, 38), ('NJ', 70, 89),
        ('NM', 870, 884), ('NV', 889, 898), ('NY', 90, 149), ('OH', 430, 459),
        ('OK', 730, 749), ('OR', 970, 979), ('PA', 150, 196), ('RI', 28, 29),
        ('SC', 290, 299), ('SD', 570, 577), ('TN', 370, 385), ('TX', 750, 799),
        ('UT', 840, 847), ('VA', 220, 246), ('VT', 50, 59), ('WA', 980, 994),
        ('WI', 530, 549), ('WV', 247, 268), ('WY', 820, 831), ('DC', 200, 205),
    )
    for state, start, end in ranges:
        if start <= value <= end:
            return state
    if value in (5, 63):
        return 'NY'
    if value in (201,):
        return 'VA'
    if value in (733, 885):
        return 'TX'
    return ''


def _normalize_gateway_zip(country_code: str, zip_code: str) -> str:
    raw = str(zip_code or '').strip().upper()
    if country_code == 'US':
        match = re.search(r'\d{5}', raw)
        return match.group(0) if match else '10001'
    if country_code == 'CA':
        cleaned = re.sub(r'[^A-Z0-9]', '', raw)
        if re.match(r'^[A-Z]\d[A-Z]\d[A-Z]\d$', cleaned):
            return f'{cleaned[:3]} {cleaned[3:]}'
        return 'M5V 2T6'
    cleaned = re.sub(r'[^A-Za-z0-9 -]', '', raw).strip()
    return (cleaned or '00000')[:20]

def _normalize_gateway_email(value: str) -> str:
    email = str(value or '').strip().lower()
    if re.match(r'^[^@\s]+@[^@\s]+\.[^@\s]+$', email):
        return email[:120]
    return ''


def _normalize_gateway_phone(country_code: str, value: str) -> str:
    digits = re.sub(r'\D+', '', str(value or ''))
    if 6 <= len(digits) <= 15:
        return digits
    return ''


def _hitoppay_address_fields(payment_data: dict, billing: dict, shipping_addr: dict) -> dict:
    address = billing if billing else shipping_addr
    notes = []
    country_code = _normalize_gateway_country(
        _first_nonempty(payment_data.get('country'), address.get('country'), shipping_addr.get('country'), default='US')
    )
    raw_zip = _first_nonempty(address.get('zip_code'), address.get('zip'), default='')
    raw_zone = _first_nonempty(address.get('state'), address.get('province'), default='')
    raw_street = _first_nonempty(address.get('address1'), address.get('address'), default='')
    raw_city = _first_nonempty(address.get('city'), default='')
    if not raw_zip:
        notes.append('zip_missing_fallback_used')
    if not raw_street:
        notes.append('street_missing_fallback_used')
    if not raw_city:
        notes.append('city_missing_fallback_used')
    zip_code = _normalize_gateway_zip(country_code, raw_zip)
    explicit_zone = _normalize_gateway_zone(country_code, raw_zone)
    zip_zone_code = _infer_us_state_from_zip(zip_code) if country_code == 'US' and raw_zip else ''
    zip_zone = US_STATE_NAMES_BY_CODE.get(zip_zone_code, '') if zip_zone_code else ''
    if zip_zone and raw_zone and zip_zone != explicit_zone:
        notes.append('zone_overridden_by_zip')
    zone = zip_zone or explicit_zone
    if not raw_zone and not zip_zone:
        notes.append('zone_missing_fallback_used')
    return {
        'address': _normalize_gateway_street(raw_street),
        'city': _ascii_gateway_text(raw_city, 'New York' if country_code == 'US' else 'City', 80),
        'country_code': country_code,
        'zip_code': zip_code,
        'zone': zone,
        'normalization_notes': notes,
    }


def _hitoppay_products(context: dict | None, order: dict) -> str:
    context = context or {}
    raw_items = context.get('items') if isinstance(context.get('items'), list) else []
    products = []
    for idx, item in enumerate(raw_items):
        if not isinstance(item, dict):
            continue
        qty = int(item.get('qty') or item.get('quantity') or 1)
        line_cents = int(item.get('line_cents') or item.get('line_amount_cents') or item.get('total_cents') or 0)
        unit_cents = int(item.get('price_cents') or item.get('unit_amount_cents') or (round(line_cents / max(qty, 1)) if line_cents else 0))
        products.append({
            'product_sku': _first_nonempty(item.get('sku'), item.get('variant_id'), item.get('product_id'), f'item-{idx + 1}'),
            'product_title': _first_nonempty(item.get('name'), item.get('title'), item.get('product_title'), 'Selected item'),
            'product_image': _first_nonempty(item.get('image_url'), item.get('image'), default=''),
            'subtotal': float(_amount_cents_to_decimal_string(line_cents or unit_cents * qty)),
            'price': float(_amount_cents_to_decimal_string(unit_cents)),
            'quantity': qty,
            'sku': _first_nonempty(item.get('sku'), item.get('variant_id'), default=''),
        })
    if not products:
        amount_cents = int(((order.get('payment_amount') or {}).get('value')) or 0)
        products.append({
            'product_sku': order.get('merchant_order_id') or 'checkout',
            'product_title': 'Checkout order',
            'product_image': '',
            'subtotal': float(_amount_cents_to_decimal_string(amount_cents)),
            'price': float(_amount_cents_to_decimal_string(amount_cents)),
            'quantity': 1,
            'sku': 'checkout',
        })
    return json.dumps(products, ensure_ascii=False, separators=(',', ':'))


def _hitoppay_request_snapshot(api_url: str, form: dict, notes: list[str] | None = None) -> dict:
    """Store enough non-sensitive data to debug provider precheck failures."""
    safe_keys = (
        'client_ip', 'order_no', 'return_uri', 'notify_url', 'success_uri',
        'first_name', 'last_name', 'email', 'telephone', 'address', 'city',
        'country_code', 'zip_code', 'zone', 'currency', 'amount',
        'total_shipping', 'host', 'user_agent',
    )
    snapshot = {key: form.get(key, '') for key in safe_keys}
    snapshot['api_host'] = urlparse(api_url).hostname or ''
    snapshot['normalization_notes'] = [str(note) for note in (notes or []) if note]
    snapshot['username'] = form.get('username', '')
    snapshot['mdkey_fingerprint'] = hashlib.sha256(str(form.get('mdkey') or '').encode('utf-8')).hexdigest()[:16] if form.get('mdkey') else ''
    snapshot['card_bin'] = str(form.get('card') or '')[:6]
    snapshot['card_last4'] = str(form.get('card') or '')[-4:] if form.get('card') else ''
    snapshot['card_length'] = len(str(form.get('card') or ''))
    snapshot['cvv_present'] = bool(form.get('security_code'))
    snapshot['cvv_length'] = len(str(form.get('security_code') or ''))
    snapshot['sensitive_fields_omitted'] = ['card', 'security_code', 'mdkey']
    return snapshot


def _hitoppay_validation_error(message: str, snapshot: dict) -> dict:
    return {
        'error': {
            'code': 'VALIDATION_ERROR',
            'message': message,
        },
        'provider_request_snapshot': snapshot,
    }


class HitoppayProvider(PaymentProvider):
    code = 'hitoppay'
    name = 'Hitoppay'
    credential_fields = (
        {
            'name': 'username',
            'label': '商户账号 username',
            'type': 'text',
            'required': True,
            'placeholder': '商务提供的 Hitoppay 商户账号',
        },
        {
            'name': 'mdkey',
            'label': '商户密钥 mdkey',
            'type': 'text',
            'required': True,
            'placeholder': '商务提供的 Hitoppay 商户密钥',
        },
        {
            'name': 'api_base_url',
            'label': 'API 地址',
            'type': 'text',
            'required': False,
            'placeholder': HITOPPAY_API_URL,
        },
    )

    def validate_credentials(self, credentials: PaymentProviderCredentials):
        if not credentials.username or not credentials.mdkey:
            raise PaymentProviderError('Missing Hitoppay username or mdkey')

    def charge(self, payload: dict, credentials: PaymentProviderCredentials, context: dict | None = None) -> dict:
        self.validate_credentials(credentials)

        payload = payload or {}
        context = context or {}
        order = payload.get('order') or {}
        payment_amount = order.get('payment_amount') or {}
        payment_data = ((order.get('payment_method') or {}).get('payment_data') or {})
        shipping = order.get('shipping') or {}
        billing = payment_data.get('billing_address') or {}
        shipping_addr = shipping.get('shipping_address') if isinstance(shipping.get('shipping_address'), dict) else {}
        address = billing or shipping_addr
        holder = payment_data.get('card_holder_name') or {}
        shipping_name = shipping.get('shipping_name') if isinstance(shipping.get('shipping_name'), dict) else {}

        first_name = _first_nonempty(holder.get('first_name'), shipping_name.get('first_name'))
        last_name = _first_nonempty(holder.get('last_name'), shipping_name.get('last_name'))
        normalization_notes = []
        if not first_name or not last_name:
            split_first, split_last = _split_name(_first_nonempty(holder.get('full_name'), shipping_name.get('full_name')))
            first_name = first_name or split_first
            last_name = last_name or split_last
            if first_name and last_name and first_name == last_name:
                normalization_notes.append('single_word_name_duplicated_for_gateway')

        base_url = (context.get('public_base_url') or '').rstrip('/')
        order_no = order.get('merchant_order_id') or ''
        return_url = payload.get('redirect_url') or (base_url + f'/payment-return?merchant_order_id={order_no}' if base_url else '')
        notify_url = context.get('notify_url') or (base_url + '/payment-webhook' if base_url else return_url)
        host = context.get('host') or ''
        api_url = (credentials.api_base_url or HITOPPAY_API_URL).strip() or HITOPPAY_API_URL
        gateway_address = _hitoppay_address_fields(payment_data, billing, shipping_addr)
        normalization_notes.extend(gateway_address.get('normalization_notes') or [])
        email = _normalize_gateway_email(shipping.get('email'))
        telephone = _normalize_gateway_phone(gateway_address['country_code'], shipping.get('phone'))
        if shipping.get('phone') and telephone != re.sub(r'\D+', '', str(shipping.get('phone') or '')):
            normalization_notes.append('phone_normalized_for_gateway')
        if not email:
            normalization_notes.append('email_invalid_or_missing')
        if not telephone:
            normalization_notes.append('phone_invalid_or_missing')

        form = {
            'client_ip': _first_nonempty((payload.get('env') or {}).get('client_ip'), context.get('client_ip'), default='0.0.0.0'),
            'order_no': order_no,
            'return_uri': return_url,
            'notify_url': notify_url,
            'success_uri': return_url,
            'first_name': first_name,
            'last_name': last_name,
            'email': email,
            'telephone': telephone,
            'address': gateway_address['address'],
            'city': gateway_address['city'],
            'country_code': gateway_address['country_code'],
            'zip_code': gateway_address['zip_code'],
            'zone': gateway_address['zone'],
            'currency': _first_nonempty(payment_amount.get('currency'), default='USD').upper(),
            'amount': _amount_cents_to_decimal_string(payment_amount.get('value')),
            'total_shipping': _amount_cents_to_decimal_string(context.get('shipping_cents') or 0),
            'product': _hitoppay_products(context, order),
            'host': host,
            'username': credentials.username,
            'mdkey': credentials.mdkey,
            'user_agent': _first_nonempty(((payload.get('env') or {}).get('browser_info') or {}).get('user_agent'), default='Mozilla/5.0'),
            'card': re.sub(r'\D+', '', _first_nonempty(payment_data.get('card_number'))),
            'expiration_month': _first_nonempty(payment_data.get('expiry_month')).zfill(2),
            'expiration_year': _first_nonempty(payment_data.get('expiry_year'))[-2:],
            'security_code': _first_nonempty(payment_data.get('cvv')),
        }
        request_snapshot = _hitoppay_request_snapshot(api_url, form, normalization_notes)
        missing_required = []
        for key in ('first_name', 'last_name', 'email', 'telephone', 'address', 'city', 'zip_code', 'zone'):
            if not str(form.get(key) or '').strip():
                missing_required.append(key)
        fallback_notes = [note for note in normalization_notes if note.endswith('_missing_fallback_used')]
        if missing_required or fallback_notes:
            detail = ', '.join(missing_required + fallback_notes)
            return _hitoppay_validation_error(f'Payment details incomplete or unsafe for gateway submission: {detail}', request_snapshot)

        print(f"Payment API Request - Provider: {self.code}, Order: {order_no}")

        try:
            response = requests.post(
                api_url,
                files={key: (None, str(value)) for key, value in form.items()},
                timeout=30,
            )
            print(f"API Response - Provider: {self.code}, Status: {response.status_code}")
            try:
                raw = response.json()
            except ValueError:
                raw = {'code': response.status_code, 'msg': response.text[:300], 'redirectUrl': '', 'trade_no': ''}
            normalized = self._normalize_response(raw, response.status_code)
            normalized['provider_request_snapshot'] = request_snapshot
            return normalized
        except requests.exceptions.RequestException as exc:
            print(f"API Connection Error - Provider: {self.code}, {type(exc).__name__}")
            return {
                'error': {
                    'code': 'REQUEST_FAILED',
                    'message': 'Failed to connect to payment gateway',
                },
                'provider_request_snapshot': request_snapshot,
            }

    def _normalize_response(self, raw: dict, http_status: int) -> dict:
        code = str(raw.get('code') if raw.get('code') is not None else http_status)
        order_status = str(raw.get('order_status') if raw.get('order_status') is not None else '')
        message = str(raw.get('msg') or '')
        redirect_url = str(raw.get('redirectUrl') or raw.get('url') or '')
        trade_no = str(raw.get('trade_no') or '')

        acquirer_failure = code.upper().startswith('T') or 'invalid address' in message.lower()
        if acquirer_failure:
            result_code = 'FAILED'
        elif code == '200' and order_status == '1':
            result_code = 'SUCCEEDED'
        elif code == '204' or order_status == '2' or redirect_url:
            result_code = 'THREEDS_REQUIRED'
        elif code == '203' or order_status == '3':
            result_code = 'PROCESSING'
        else:
            result_code = 'FAILED'

        result = {
            'result_code': result_code,
            'result_message': message or result_code,
            'merchant_order_id': raw.get('source_order_no') or raw.get('order_no') or raw.get('out_trade_no') or '',
            'payment_id': trade_no,
            'provider_code': self.code,
            'provider_raw_code': code,
            'provider_order_status': order_status,
        }
        if result_code == 'THREEDS_REQUIRED' and redirect_url:
            result['next_action'] = {'redirect_url': redirect_url}

        normalized = {'data': {'result': result}, 'provider_response': raw}
        return normalized


_PROVIDERS = {
    DiandianPayProvider.code: DiandianPayProvider(),
    HitoppayProvider.code: HitoppayProvider(),
}


def normalize_provider_code(code):
    code = (code or '').strip().lower()
    return code or DEFAULT_PAYMENT_PROVIDER_CODE


def get_payment_provider(code=None):
    provider_code = normalize_provider_code(code)
    provider = _PROVIDERS.get(provider_code)
    if not provider:
        raise PaymentProviderError(f'Unsupported payment provider: {provider_code}')
    return provider


def list_payment_providers():
    return [
        {
            'code': provider.code,
            'name': provider.name,
            'credential_fields': list(provider.credential_fields),
        }
        for provider in _PROVIDERS.values()
    ]
