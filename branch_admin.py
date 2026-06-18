"""分部后台 (子后台) — 严格阉割版

绝对红线：
- 完整卡号/CVV/解密数据 → 永远不暴露给分部
- 凭证管理 / 费率管理 → 完全不存在路由
- 订单详情接口 → 完全不存在路由
- 分部只看自己 branch_id 的订单脱敏摘要 + 自己范围的统计
"""
from datetime import datetime, timedelta
import json
import re
from urllib.parse import parse_qs, urlparse

from flask import Blueprint, request, session, render_template, redirect
from sqlalchemy import func
from models import db, PaymentOrder, CheckoutScriptEvent, CheckoutSession
from branches import (
    get_branch_by_slug, verify_branch_password, branch_admin_required, is_valid_slug
)

branch_admin_bp = Blueprint('branch_admin', __name__)

SHOPLAZZA_BRANCH_SETTINGS_FIELDS = {
    'shipping_label',
    'shipping_fee_cents',
    'shipping_rules_json',
    'mobile_summary_default_open',
    'shipping_note',
    'free_shipping_hint',
    'discount_source',
    'discount_rules_json',
    'exit_offer_enabled',
    'exit_offer_code',
    'exit_offer_kicker',
    'exit_offer_title',
    'exit_offer_message',
    'exit_offer_image_url',
    'exit_offer_apply_text',
    'exit_offer_decline_text',
}


def _render_branch_admin(**context):
    """Render branch admin templates without changing route or form behavior."""
    return render_template('branch_admin/dashboard.html', **context)

def _json_list(raw: str):
    try:
        data = json.loads(raw or '[]')
    except (TypeError, ValueError):
        return []
    return data if isinstance(data, list) else []


def _clean_pixel_setting(value: str, max_len=160) -> str | None:
    value = str(value or '').strip()[:max_len]
    if not value:
        return None
    if not re.match(r'^[A-Za-z0-9_\-./:]+$', value):
        raise ValueError('广告像素 ID 只能包含字母、数字、横线、下划线、点、斜杠或冒号，不能填写脚本代码。')
    return value


FUNNEL_INTERCEPT_EVENTS = {
    'intercept', 'pointer_match', 'mouse_match', 'click_match', 'touch_match', 'key_match',
    'spz_cart_checkout', 'native_nav_block', 'guard_pending_checkout', 'submit_match',
    'form_submit_match', 'document_submit_match',
}
FUNNEL_CART_READY_EVENTS = {
    'cart_session_checkout', 'cart_session_official_cart_api', 'cart_session_network_read',
    'cart_session_fallback_checkout', 'cart_session_sync', 'cart_session_add',
}
FUNNEL_SESSION_EVENTS = {'session_ok'}
FUNNEL_REDIRECT_EVENTS = {'session_redirect', 'session_redirect_proxy', 'start_redirect', 'session_direct_redirect'}
FUNNEL_PAY_PAGE_EVENTS = {'checkout_page_view'}
FUNNEL_PAYMENT_SUBMIT_EVENTS = {'payment_submit'}
FUNNEL_PAYMENT_SUCCESS_EVENTS = {'payment_success'}
FUNNEL_3DS_EVENTS = {'payment_3ds_redirect'}
FUNNEL_3DS_MANUAL_EVENTS = {'payment_3ds_manual_continue'}
FUNNEL_3DS_STALLED_EVENTS = {'payment_3ds_redirect_stalled'}
FUNNEL_ERROR_EVENTS = {
    'cart_error', 'cart_session_error', 'session_direct_error', 'redirect_stalled',
    'app_proxy_api_error', 'app_proxy_404_recover', 'payment_validation_error',
    'payment_failed', 'payment_network_error', 'payment_3ds_redirect_stalled',
}


def _funnel_hours(value) -> int:
    allowed = {1, 6, 24, 72, 168, 720}
    try:
        hours = int(value or 24)
    except (TypeError, ValueError):
        return 24
    return hours if hours in allowed else 24


def _pct(num: int, den: int) -> float:
    return round((float(num or 0) / float(den or 1)) * 100, 1) if den else 0.0


def _event_trace(detail: str) -> str:
    token = (detail or '').strip().split(' ', 1)[0]
    return token[:64] if token else ''


def _source_from_href(href: str) -> str:
    try:
        parsed = urlparse(href or '')
        qs = parse_qs(parsed.query or '')
    except Exception:
        return 'direct'
    if qs.get('ttclid') or 'tiktok' in (href or '').lower():
        return 'tiktok'
    if qs.get('fbclid') or qs.get('utm_source', [''])[0].lower() in ('facebook', 'fb', 'meta', 'instagram', 'ig'):
        return 'meta'
    if qs.get('gclid') or qs.get('utm_source', [''])[0].lower() in ('google', 'adwords'):
        return 'google'
    source = (qs.get('utm_source') or [''])[0].strip().lower()
    return source[:24] if source else 'direct'


def _page_type_from_href(href: str) -> str:
    try:
        path = (urlparse(href or '').path or '').lower()
    except Exception:
        path = ''
    if '/cart' in path:
        return 'cart'
    if '/products/' in path:
        return 'product'
    if '/collections/' in path:
        return 'collection'
    if '/checkout' in path or '/apps/zf-checkout' in path:
        return 'checkout'
    return 'other'


def _browser_from_detail_href(detail: str, href: str) -> str:
    text = f'{detail or ""} {href or ""}'.lower()
    if 'env=tiktok_webview' in text or 'tiktok' in text or 'ttclid' in text:
        return 'TikTok WebView'
    if 'env=meta_webview' in text or 'fbclid' in text or 'facebook' in text or 'instagram' in text:
        return 'Meta WebView'
    if 'env=chrome' in text:
        return 'Chrome'
    if 'env=safari' in text or 'safari' in text:
        return 'Safari'
    if 'chrome' in text:
        return 'Chrome'
    return 'Unknown'


def _top_counts(items, limit=6):
    counts = {}
    for item in items:
        counts[item] = counts.get(item, 0) + 1
    return sorted(counts.items(), key=lambda kv: kv[1], reverse=True)[:limit]


def _trace_set(events, event_names) -> set:
    names = set(event_names or [])
    traces = set()
    for ev in events:
        if ev.event not in names:
            continue
        trace = _event_trace(ev.detail)
        if trace:
            traces.add(trace)
    return traces


def _event_trace_key(ev) -> str:
    trace = _event_trace(ev.detail)
    page = (ev.href or '').split('?', 1)[0][:180]
    reason = ' '.join((ev.detail or '').strip().split(' ')[1:4])[:80]
    return f'{ev.event}|{trace}|{reason}|{page}' if trace else f'{ev.event}|{ev.id}'


def _monotonic_step_count(raw_count: int, previous_count: int | None) -> int:
    raw_count = max(0, int(raw_count or 0))
    if previous_count is None:
        return raw_count
    return min(raw_count, max(0, int(previous_count or 0)))


def _branch_funnel_data(branch, hours: int) -> dict:
    hours = _funnel_hours(hours)
    since = datetime.utcnow() - timedelta(hours=hours)
    events = (
        CheckoutScriptEvent.query
        .filter(CheckoutScriptEvent.branch_id == branch.id, CheckoutScriptEvent.created_at >= since)
        .order_by(CheckoutScriptEvent.created_at.asc())
        .limit(5000)
        .all()
    )
    event_counts = {}
    for ev in events:
        event_counts[ev.event] = event_counts.get(ev.event, 0) + 1

    sessions_q = CheckoutSession.query.filter(CheckoutSession.branch_id == branch.id, CheckoutSession.created_at >= since)
    orders_q = PaymentOrder.query.filter(PaymentOrder.branch_id == branch.id, PaymentOrder.created_at >= since)
    checkout_sessions = sessions_q.count()
    payment_attempts = orders_q.count()
    paid_orders = orders_q.filter(PaymentOrder.status == 'SUCCEEDED').count()
    failed_orders = orders_q.filter(PaymentOrder.status.in_(['FAILED', 'CARD_DECLINED', 'VALIDATION_ERROR'])).count()
    writeback_ok = orders_q.filter(
        PaymentOrder.status == 'SUCCEEDED',
        (PaymentOrder.shoplazza_writeback_error.is_(None)) | (PaymentOrder.shoplazza_writeback_error == ''),
    ).count()
    paid_amount = orders_q.with_entities(func.sum(func.coalesce(PaymentOrder.base_amount_cents, PaymentOrder.amount_cents))).filter(PaymentOrder.status == 'SUCCEEDED').scalar() or 0

    load_traces = _trace_set(events, {'load'})
    click_traces = _trace_set(events, FUNNEL_INTERCEPT_EVENTS)
    cart_ready_traces = _trace_set(events, FUNNEL_CART_READY_EVENTS)
    session_traces = _trace_set(events, FUNNEL_SESSION_EVENTS)
    redirect_traces = _trace_set(events, FUNNEL_REDIRECT_EVENTS)
    pay_page_traces = _trace_set(events, FUNNEL_PAY_PAGE_EVENTS)
    payment_submit_traces = _trace_set(events, FUNNEL_PAYMENT_SUBMIT_EVENTS)
    payment_success_traces = _trace_set(events, FUNNEL_PAYMENT_SUCCESS_EVENTS)
    three_ds_redirects = len(_trace_set(events, FUNNEL_3DS_EVENTS))
    three_ds_manual = len(_trace_set(events, FUNNEL_3DS_MANUAL_EVENTS))
    three_ds_stalled = len(_trace_set(events, FUNNEL_3DS_STALLED_EVENTS))

    raw_loads = len(load_traces)
    raw_checkout_clicks = len(click_traces)
    raw_cart_ready = len(cart_ready_traces)
    raw_session_ready = max(len(session_traces), checkout_sessions)
    raw_entered_checkout = max(len(redirect_traces), len(pay_page_traces), checkout_sessions, payment_attempts)
    raw_payment_attempts = max(payment_attempts, len(payment_submit_traces))
    raw_paid_orders = max(paid_orders, len(payment_success_traces))

    loads = raw_loads
    checkout_clicks = _monotonic_step_count(raw_checkout_clicks, loads)
    cart_ready = _monotonic_step_count(raw_cart_ready, checkout_clicks)
    session_ready = _monotonic_step_count(raw_session_ready, cart_ready)
    entered_checkout = _monotonic_step_count(raw_entered_checkout, session_ready)
    pay_page_views = entered_checkout
    payment_attempts = _monotonic_step_count(raw_payment_attempts, entered_checkout)
    paid_orders = _monotonic_step_count(raw_paid_orders, payment_attempts)
    writeback_ok = _monotonic_step_count(writeback_ok, paid_orders)
    error_events_unique = {_event_trace_key(ev) for ev in events if ev.event in FUNNEL_ERROR_EVENTS}
    errors = len(error_events_unique)

    steps = [
        {'key': 'load', 'label': '页面加载脚本', 'count': loads, 'base': max(loads, 1)},
        {'key': 'click', 'label': '点击 Checkout / Buy Now', 'count': checkout_clicks, 'base': loads},
        {'key': 'cart', 'label': '购物车同步成功', 'count': cart_ready, 'base': checkout_clicks},
        {'key': 'session', 'label': '创建收银 Session', 'count': session_ready, 'base': max(cart_ready, checkout_clicks)},
        {'key': 'pay_page', 'label': '进入支付页', 'count': entered_checkout, 'base': session_ready},
        {'key': 'pay_submit', 'label': '提交支付', 'count': payment_attempts, 'base': entered_checkout},
        {'key': 'paid', 'label': '支付成功', 'count': paid_orders, 'base': payment_attempts},
        {'key': 'writeback', 'label': '店匠回传成功', 'count': writeback_ok, 'base': paid_orders},
    ]
    for step in steps:
        step['rate'] = _pct(step['count'], step['base'])
        step['drop'] = max(0, int(step['base'] or 0) - int(step['count'] or 0)) if step['base'] else 0

    source_counts = _top_counts(_source_from_href(ev.href) for ev in events)
    page_counts = _top_counts(_page_type_from_href(ev.href) for ev in events)
    browser_counts = _top_counts(_browser_from_detail_href(ev.detail, ev.href) for ev in events)
    webview_rows = []
    for env_name in ('TikTok WebView', 'Meta WebView'):
        env_events = [ev for ev in events if _browser_from_detail_href(ev.detail, ev.href) == env_name]
        env_submits = sum(1 for ev in env_events if ev.event in FUNNEL_PAYMENT_SUBMIT_EVENTS)
        env_paid = sum(1 for ev in env_events if ev.event in FUNNEL_PAYMENT_SUCCESS_EVENTS)
        env_3ds = sum(1 for ev in env_events if ev.event in FUNNEL_3DS_EVENTS)
        env_stalled = sum(1 for ev in env_events if ev.event in FUNNEL_3DS_STALLED_EVENTS)
        if env_events or env_submits or env_3ds or env_stalled:
            webview_rows.append({
                'name': env_name,
                'events': len(env_events),
                'submits': env_submits,
                'paid': env_paid,
                'three_ds': env_3ds,
                'stalled': env_stalled,
                'pay_rate': _pct(env_paid, env_submits),
            })
    error_type_counts = {}
    for ev in events:
        if ev.event in FUNNEL_ERROR_EVENTS:
            key = _event_trace_key(ev)
            error_type_counts.setdefault(ev.event, set()).add(key)
    error_counts = sorted(
        [(k, len(v)) for k, v in error_type_counts.items() if v],
        key=lambda kv: kv[1],
        reverse=True,
    )[:8]

    bucket_fmt = '%m-%d %H:00' if hours <= 72 else '%m-%d'
    trend = {}
    for ev in events:
        key = ev.created_at.strftime(bucket_fmt) if ev.created_at else ''
        if not key:
            continue
        row = trend.setdefault(key, {'label': key, 'loads': 0, 'clicks': 0, 'errors': 0, 'paid': 0})
        if ev.event == 'load':
            row['loads'] += 1
        if ev.event in FUNNEL_INTERCEPT_EVENTS:
            row['clicks'] += 1
        if ev.event in FUNNEL_ERROR_EVENTS:
            row['errors'] += 1
    for created_at, status in orders_q.with_entities(PaymentOrder.created_at, PaymentOrder.status).all():
        key = created_at.strftime(bucket_fmt) if created_at else ''
        if not key:
            continue
        row = trend.setdefault(key, {'label': key, 'loads': 0, 'clicks': 0, 'errors': 0, 'paid': 0})
        if status == 'SUCCEEDED':
            row['paid'] += 1
    trend_rows = [trend[k] for k in sorted(trend.keys())][-24:]

    traces = {}
    for ev in events[-800:]:
        trace = _event_trace(ev.detail)
        if not trace:
            continue
        item = traces.setdefault(trace, {'trace': trace, 'last_at': ev.created_at, 'href': ev.href, 'events': []})
        item['last_at'] = ev.created_at or item['last_at']
        item['href'] = ev.href or item['href']
        if not item['events'] or item['events'][-1] != ev.event:
            item['events'].append(ev.event)
    recent_paths = sorted(traces.values(), key=lambda row: row.get('last_at') or datetime.min, reverse=True)[:10]
    for row in recent_paths:
        row['event_text'] = ' → '.join(row['events'][-8:])
        row['last_at_text'] = row['last_at'].strftime('%m-%d %H:%M:%S') if row.get('last_at') else ''

    return {
        'hours': hours,
        'since': since,
        'steps': steps,
        'loads': loads,
        'checkout_clicks': checkout_clicks,
        'cart_ready': cart_ready,
        'checkout_sessions': checkout_sessions,
        'pay_page_views': pay_page_views,
        'payment_attempts': payment_attempts,
        'paid_orders': paid_orders,
        'failed_orders': failed_orders,
        'writeback_ok': writeback_ok,
        'paid_amount': paid_amount / 100,
        'errors': errors,
        'pay_success_rate': _pct(paid_orders, payment_attempts),
        'checkout_to_paid_rate': _pct(paid_orders, checkout_clicks),
        'source_counts': source_counts,
        'page_counts': page_counts,
        'browser_counts': browser_counts,
        'webview_rows': webview_rows,
        'three_ds_redirects': three_ds_redirects,
        'three_ds_manual': three_ds_manual,
        'three_ds_stalled': three_ds_stalled,
        'error_counts': error_counts,
        'trend': trend_rows,
        'recent_paths': recent_paths,
        'event_counts': event_counts,
    }
@branch_admin_bp.route('/b/<slug>/admin', methods=['GET', 'POST'])
def branch_admin(slug):
    if not is_valid_slug(slug):
        return "Not found", 404
    branch = get_branch_by_slug(slug)
    if not branch or not branch.active:
        return "Branch not found or inactive.", 404

    # 登出
    if request.args.get('action') == 'logout':
        session.pop('branch_admin_slug', None)
        session.pop('branch_admin_id', None)
        return redirect(f'/b/{slug}/admin')

    # 登录
    if request.method == 'POST' and request.form.get('action') == 'login':
        pwd = request.form.get('password', '')
        b = verify_branch_password(slug, pwd)
        if b:
            session['branch_admin_slug'] = slug
            session['branch_admin_id'] = b.id
            session['branch_last_activity'] = datetime.utcnow().timestamp()
            return redirect(f'/b/{slug}/admin')
        return _render_branch_admin(logged_in=False, branch=branch, error='密码错误')

    # 未登录
    if session.get('branch_admin_slug') != slug:
        return _render_branch_admin(logged_in=False, branch=branch, error=None)

    save_message = None
    save_error = None
    requested_tab = (request.args.get('tab') or '').strip().lower()
    preferred_tab = requested_tab if requested_tab in ('orders', 'funnel', 'settings') else ''
    if request.method == 'POST' and request.form.get('action') == 'update_shoplazza_settings':
        if branch.branch_type != 'shoplazza':
            save_error = '当前分部不是店匠分部，不能修改店匠结账配置。'
        else:
            try:
                from shoplazza_client import parse_shoplazza_form, apply_shoplazza_fields

                parsed = parse_shoplazza_form(request.form)
                allowed = {
                    key: value
                    for key, value in parsed.items()
                    if key in SHOPLAZZA_BRANCH_SETTINGS_FIELDS
                }
                if request.form.get('settings_js_ready') != '1':
                    allowed['shipping_rules_json'] = branch.shipping_rules_json
                    allowed['discount_rules_json'] = branch.discount_rules_json
                apply_shoplazza_fields(branch, allowed, update_token=False, sync_identity=False)
                branch.meta_pixel_id = _clean_pixel_setting(request.form.get('meta_pixel_id'), 80)
                branch.tiktok_pixel_id = _clean_pixel_setting(request.form.get('tiktok_pixel_id'), 80)
                branch.google_tag_id = _clean_pixel_setting(request.form.get('google_tag_id'), 80)
                branch.google_ads_send_to = _clean_pixel_setting(request.form.get('google_ads_send_to'), 160)
                db.session.commit()
                save_message = '店匠结账运营配置已保存。'
                preferred_tab = 'settings'
            except ValueError as exc:
                db.session.rollback()
                save_error = str(exc)
                preferred_tab = 'settings'
            except Exception:
                db.session.rollback()
                save_error = '保存失败，请稍后再试。'
                preferred_tab = 'settings'

    # ===== 已登录：看自己的订单（含高级筛选） =====
    try:
        page = max(1, int(request.args.get('page', 1) or 1))
    except (ValueError, TypeError):
        page = 1
    per_page = 20
    search = (request.args.get('search') or '').strip()
    status_filter = (request.args.get('status') or '').strip().upper()
    last4 = (request.args.get('last4') or '').strip()
    email = (request.args.get('email') or '').strip()
    start_date = (request.args.get('start_date') or '').strip()
    end_date = (request.args.get('end_date') or '').strip()
    min_amount = (request.args.get('min_amount') or '').strip()
    max_amount = (request.args.get('max_amount') or '').strip()

    q = PaymentOrder.query.filter(PaymentOrder.branch_id == branch.id)
    if search:
        q = q.filter(PaymentOrder.merchant_order_id.ilike(f'%{search}%'))
    if status_filter:
        q = q.filter(PaymentOrder.status == status_filter)
    if last4:
        digits = ''.join(c for c in last4 if c.isdigit())[-4:]
        if digits:
            q = q.filter(PaymentOrder.card_last4 == digits)
    if email:
        q = q.filter(PaymentOrder.customer_email.ilike(f'%{email}%'))
    # 日期范围
    try:
        if start_date:
            sd = datetime.strptime(start_date, '%Y-%m-%d')
            q = q.filter(PaymentOrder.created_at >= sd)
        if end_date:
            from datetime import timedelta as _td
            ed = datetime.strptime(end_date, '%Y-%m-%d')
            q = q.filter(PaymentOrder.created_at < ed + _td(days=1))
    except ValueError:
        pass
    # 金额范围（分部只看 base，所以筛选也基于 base）
    base_col = func.coalesce(PaymentOrder.base_amount_cents, PaymentOrder.amount_cents)
    def _to_cents(s):
        try:
            v = float(s)
            if not (v == v) or v in (float('inf'), float('-inf')):  # NaN/Inf
                return None
            return max(0, min(10**12, int(v * 100)))
        except (ValueError, TypeError, OverflowError):
            return None
    mn, mx = _to_cents(min_amount), _to_cents(max_amount)
    if mn is not None:
        q = q.filter(base_col >= mn)
    if mx is not None:
        q = q.filter(base_col <= mx)

    total = q.count()
    total_pages = max(1, (total + per_page - 1) // per_page)
    orders = q.order_by(PaymentOrder.created_at.desc()).offset((page - 1) * per_page).limit(per_page).all()

    from urllib.parse import urlencode
    filter_qs = urlencode({k: v for k, v in {
        'search': search, 'status': status_filter, 'last4': last4, 'email': email,
        'start_date': start_date, 'end_date': end_date,
        'min_amount': min_amount, 'max_amount': max_amount,
    }.items() if v})

    # 统计（基于当前筛选结果；q 已含所有筛选 + branch_id 隔离）
    base_col_sum = func.sum(func.coalesce(PaymentOrder.base_amount_cents, PaymentOrder.amount_cents))
    success_count = q.with_entities(func.count(PaymentOrder.id)).filter(PaymentOrder.status == 'SUCCEEDED').scalar() or 0
    success_amount = q.with_entities(base_col_sum).filter(PaymentOrder.status == 'SUCCEEDED').scalar() or 0
    failed_amount = q.with_entities(base_col_sum).filter(
        PaymentOrder.status.in_(['FAILED', 'CARD_DECLINED', 'VALIDATION_ERROR'])
    ).scalar() or 0
    stats = {
        'total': total,
        'success_amount': (success_amount or 0) / 100,
        'failed_amount': (failed_amount or 0) / 100,
        'success_rate': round(success_count / total * 100, 1) if total else 0,
    }
    shipping_rules = _json_list(branch.shipping_rules_json)
    discount_rules = _json_list(branch.discount_rules_json)
    funnel = _branch_funnel_data(branch, _funnel_hours(request.args.get('funnel_hours'))) if branch.branch_type == 'shoplazza' else {}
    if not preferred_tab:
        preferred_tab = 'orders'

    return _render_branch_admin(
        logged_in=True, branch=branch, orders=orders, stats=stats,
        page=page, total_pages=total_pages, total=total,
        search=search, status_filter=status_filter,
        last4=last4, email=email,
        start_date=start_date, end_date=end_date,
        min_amount=min_amount, max_amount=max_amount,
        filter_qs=filter_qs,
        save_message=save_message, save_error=save_error,
        shipping_rules=shipping_rules, discount_rules=discount_rules,
        funnel=funnel, preferred_tab=preferred_tab,
    )
