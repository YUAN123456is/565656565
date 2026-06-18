from flask import Blueprint, render_template, request, session, jsonify, current_app
from functools import wraps
from models import db, PaymentOrder, CredentialAudit, CheckoutScriptEvent
from credentials import (
    get_credentials, mask_credential, credential_fingerprint,
    get_fee_rate_pct, save_fee_rate_pct, FEE_RATE_MAX_PCT,
    provider_credential_statuses, save_provider_credentials,
)
from branches import (
    list_branches, create_branch, update_branch, delete_branch, get_branch_by_id, FEE_RATE_MAX_PCT as BRANCH_FEE_MAX,
    get_h5_app_secret,
)
from payment_providers import get_payment_provider, list_payment_providers
from sqlalchemy import func, desc
import base64
import os
import re
import shutil
import subprocess
import threading
import time
import json
import hashlib
from datetime import datetime, timedelta
from werkzeug.utils import secure_filename

admin_bp = Blueprint('admin', __name__)

LOGO_UPLOAD_EXTS = {'png', 'jpg', 'jpeg', 'webp', 'gif'}
LOGO_UPLOAD_MAX_BYTES = 512 * 1024
LOGO_UPLOAD_MIME = {
    'png': 'image/png',
    'jpg': 'image/jpeg',
    'jpeg': 'image/jpeg',
    'webp': 'image/webp',
    'gif': 'image/gif',
}


def _render_admin(**context):
    """Render the admin dashboard from templates while preserving existing context."""
    return render_template('admin/dashboard.html', **context)


def _clean_branch_logo_url(value: str) -> str:
    value = (value or '').strip()
    if not value:
        return ''
    if re.match(r'^data:image/(png|jpeg|webp|gif);base64,[A-Za-z0-9+/=\s]+$', value, flags=re.IGNORECASE):
        compact = re.sub(r'\s+', '', value)
        if len(compact) > int(LOGO_UPLOAD_MAX_BYTES * 1.45):
            raise ValueError('Logo 图片太大，请上传 512KB 以内的图片')
        return compact
    if value.startswith('/static/uploads/branch_logos/'):
        return value
    if value.startswith(('http://', 'https://')):
        return value[:1000]
    raise ValueError('Logo URL 必须是 http/https，或使用后台上传图片')


def _save_branch_logo_upload(file_storage, branch_slug: str) -> str:
    if not file_storage or not getattr(file_storage, 'filename', ''):
        return ''
    filename = secure_filename(file_storage.filename or '')
    ext = filename.rsplit('.', 1)[-1].lower() if '.' in filename else ''
    if ext not in LOGO_UPLOAD_EXTS:
        raise ValueError('Logo 只支持 png、jpg、jpeg、webp、gif')
    payload = file_storage.read(LOGO_UPLOAD_MAX_BYTES + 1)
    try:
        file_storage.stream.seek(0)
    except Exception:
        pass
    if len(payload or b'') > LOGO_UPLOAD_MAX_BYTES:
        raise ValueError('Logo 图片太大，请上传 512KB 以内的图片')
    if not payload:
        return ''
    encoded = base64.b64encode(payload).decode('ascii')
    return f"data:{LOGO_UPLOAD_MIME[ext]};base64,{encoded}"


CHECKOUT_EXTENSION_DELETE_TARGETS = [
    'navigate',
    'header',
    'contactInformationHeader',
    'shippingAddressHeader',
    'deliveryMethodHeader',
    'paymentHeader',
    'addressCard',
    'returnBtn',
]


def _public_base_url_from_request() -> str:
    proto = request.headers.get('X-Forwarded-Proto') or request.scheme or 'https'
    host = request.headers.get('X-Forwarded-Host') or request.host
    if host.endswith('.trycloudflare.com'):
        proto = 'https'
    return f'{proto}://{host}'.rstrip('/')


def _sanitize_cli_log(text: str, token: str = '') -> str:
    value = (text or '').replace('\r\n', '\n').replace('\r', '\n')
    if token:
        value = value.replace(token, token[:4] + '…' + token[-4:] if len(token) > 10 else '***')
    return value[-12000:]


def _checkout_extension_project_dir(app_obj, branch) -> str:
    env_key = f'SHOPLAZZA_CHECKOUT_EXTENSION_PROJECT_{branch.slug.upper().replace("-", "_")}'
    configured = (os.environ.get(env_key) or '').strip()
    if configured:
        return configured
    base_dir = (os.environ.get('SHOPLAZZA_CHECKOUT_EXTENSION_PROJECT') or '').strip()
    if base_dir:
        return os.path.join(base_dir, branch.slug)
    return os.path.join(app_obj.instance_path, 'shoplazza_checkout_extensions', branch.slug)


def _write_checkout_extension_project(branch, project_dir: str, extension_source: str, public_base_url: str) -> None:
    """Generate/update a CLI project payload. Existing CLI config files are preserved."""
    os.makedirs(project_dir, exist_ok=True)
    src_dir = os.path.join(project_dir, 'src')
    os.makedirs(src_dir, exist_ok=True)
    package_path = os.path.join(project_dir, 'package.json')
    extension_json = {
        'version': '1.0',
        'deleteTarget': CHECKOUT_EXTENSION_DELETE_TARGETS,
        'placeholder': {},
        'templateName': 'checkout',
        'themeName': '',
        'extensionName': f'zf-native-redirect-{branch.slug}',
    }
    package_json = {
        'name': f'zf-native-redirect-{branch.slug}',
        'version': '1.0.0',
        'private': True,
        'scripts': {
            'deploy': 'shoplazza app deploy --path .',
        },
        'dependencies': {
            'shoplazza-extension-ui': 'latest',
        },
    }
    if os.path.exists(package_path):
        try:
            with open(package_path, 'r', encoding='utf-8') as fh:
                existing_package = json.load(fh)
            if isinstance(existing_package, dict):
                deps = existing_package.setdefault('dependencies', {})
                if not isinstance(deps, dict):
                    deps = {}
                    existing_package['dependencies'] = deps
                if 'shoplazza-extension-ui' not in deps:
                    deps['shoplazza-extension-ui'] = 'latest'
                scripts = existing_package.setdefault('scripts', {})
                if not isinstance(scripts, dict):
                    scripts = {}
                    existing_package['scripts'] = scripts
                if 'deploy' not in scripts:
                    scripts['deploy'] = 'shoplazza app deploy --path .'
                package_json = existing_package
        except (OSError, ValueError, TypeError):
            pass
    if package_json:
        with open(package_path, 'w', encoding='utf-8') as fh:
            json.dump(package_json, fh, ensure_ascii=False, indent=2)
            fh.write('\n')
    with open(os.path.join(project_dir, 'extension.json'), 'w', encoding='utf-8') as fh:
        json.dump(extension_json, fh, ensure_ascii=False, indent=2)
        fh.write('\n')
    with open(os.path.join(src_dir, 'index.js'), 'w', encoding='utf-8') as fh:
        fh.write(extension_source)
        if not extension_source.endswith('\n'):
            fh.write('\n')
    with open(os.path.join(project_dir, 'README_ZF_DEPLOY.md'), 'w', encoding='utf-8') as fh:
        fh.write(
            '# ZF Checkout Extension\n\n'
            f'- Branch: `{branch.slug}`\n'
            f'- Store: `{branch.shoplazza_store_host or ""}`\n'
            f'- Source URL: `{public_base_url}/b/{branch.slug}/shoplazza-checkout-extension.js`\n'
            '- Deploy command: `shoplazza app deploy --path .`\n'
        )


def _render_checkout_extension_source(branch) -> str:
    with current_app.test_client() as client:
        resp = client.get(f'/b/{branch.slug}/shoplazza-checkout-extension.js')
    if resp.status_code != 200:
        raise ValueError(f'生成 Checkout Extension 源码失败：HTTP {resp.status_code}')
    source = resp.get_data(as_text=True)
    if "import { extend } from 'shoplazza-extension-ui';" not in source or 'Checkout::RenderBefore' not in source:
        raise ValueError('生成的 Checkout Extension 源码不完整')
    return source


def _run_checkout_extension_deploy_job(app_obj, branch_id: int, public_base_url: str, extension_source: str, token: str) -> None:
    with app_obj.app_context():
        b = get_branch_by_id(branch_id)
        if not b:
            return
        project_dir = _checkout_extension_project_dir(app_obj, b)
        try:
            _write_checkout_extension_project(b, project_dir, extension_source, public_base_url)
            started = datetime.utcnow().strftime('%Y-%m-%d %H:%M:%S UTC')
            log_parts = [
                f'Project: {project_dir}',
                f'Started: {started}',
            ]
            node_modules = os.path.join(project_dir, 'node_modules')
            package_path = os.path.join(project_dir, 'package.json')
            if (
                os.path.exists(package_path)
                and not os.path.isdir(node_modules)
                and os.environ.get('SHOPLAZZA_EXTENSION_SKIP_NPM_INSTALL') != '1'
            ):
                npm = shutil.which(os.environ.get('NPM_BIN', 'npm'))
                if not npm:
                    raise RuntimeError('未找到 npm。请先安装 Node.js，并确认 npm 在 PATH 中')
                npm_cmd = [npm, 'install', '--omit=dev']
                npm_result = subprocess.run(
                    npm_cmd,
                    cwd=project_dir,
                    capture_output=True,
                    text=True,
                    timeout=int(os.environ.get('SHOPLAZZA_EXTENSION_NPM_TIMEOUT', '420')),
                )
                log_parts.append(
                    f'$ {" ".join(npm_cmd)}\n'
                    f'Exit code: {npm_result.returncode}\n\n'
                    f'--- npm stdout ---\n{npm_result.stdout or ""}\n'
                    f'--- npm stderr ---\n{npm_result.stderr or ""}'
                )
                if npm_result.returncode != 0:
                    b.shoplazza_extension_project_path = project_dir
                    b.shoplazza_extension_status = 'error'
                    b.shoplazza_extension_last_log = _sanitize_cli_log('\n\n'.join(log_parts), token)
                    db.session.commit()
                    return
            cli = os.environ.get('SHOPLAZZA_CLI_BIN', 'shoplazza')
            if not shutil.which(cli) and not os.path.exists(cli):
                raise RuntimeError(f'未找到 Shoplazza CLI：{cli}。请先在服务器安装 npm install -g shoplazza-cli')
            env = os.environ.copy()
            env['CI'] = '1'
            env['SHOPLAZZA_STORE'] = b.shoplazza_store_host or ''
            if token:
                env['SHOPLAZZA_TOKEN'] = token
            cmd = [cli, 'app', 'deploy', '--path', project_dir]
            result = subprocess.run(
                cmd,
                cwd=project_dir,
                env=env,
                capture_output=True,
                text=True,
                timeout=int(os.environ.get('SHOPLAZZA_EXTENSION_DEPLOY_TIMEOUT', '420')),
            )
            raw_log = (
                f'$ {" ".join(cmd)}\n'
                f'Exit code: {result.returncode}\n\n'
                f'--- stdout ---\n{result.stdout or ""}\n'
                f'--- stderr ---\n{result.stderr or ""}'
            )
            log_parts.append(raw_log)
            b.shoplazza_extension_project_path = project_dir
            b.shoplazza_extension_last_log = _sanitize_cli_log('\n\n'.join(log_parts), token)
            if result.returncode == 0:
                b.shoplazza_extension_status = 'deployed'
                b.shoplazza_extension_deployed_at = datetime.utcnow()
            else:
                b.shoplazza_extension_status = 'error'
            audit = CredentialAudit(
                action='DEPLOY_SHOPLAZZA_CHECKOUT_EXTENSION',
                merchant_id='',
                key_fingerprint=f'branch={b.slug}',
                changed_by='system',
                ip_address='background',
                notes=(b.shoplazza_extension_last_log or '')[:4000],
            )
            db.session.add(audit)
            db.session.commit()
        except Exception as exc:
            b = get_branch_by_id(branch_id)
            if b:
                b.shoplazza_extension_status = 'error'
                b.shoplazza_extension_project_path = project_dir
                b.shoplazza_extension_last_log = _sanitize_cli_log(f'{type(exc).__name__}: {exc}', token)
                audit = CredentialAudit(
                    action='DEPLOY_SHOPLAZZA_CHECKOUT_EXTENSION',
                    merchant_id='',
                    key_fingerprint=f'branch={b.slug}',
                    changed_by='system',
                    ip_address='background',
                    notes=(b.shoplazza_extension_last_log or '')[:4000],
                )
                db.session.add(audit)
                db.session.commit()

def is_logged_in():
    """检查是否已登录"""
    if not session.get('admin_logged_in'):
        return False
    # 检查session超时（30分钟）
    last_activity = session.get('last_activity')
    if last_activity:
        if datetime.now().timestamp() - last_activity > 1800:  # 30分钟
            session.clear()
            return False
    session['last_activity'] = datetime.now().timestamp()
    return True

@admin_bp.route('/admin/login', methods=['GET', 'POST'])
def admin_panel():
    """统一的管理后台页面 - 包含登录、订单管理、凭证管理"""

    # 处理登录
    if request.method == 'POST' and request.form.get('action') == 'login':
        password = request.form.get('password')
        admin_password = os.environ.get('ADMIN_PASSWORD')

        # 如果未设置管理员密码，拒绝登录（安全加固）
        if not admin_password:
            return _render_admin(
                error="管理员密码未配置，请联系系统管理员", 
                logged_in=False
            )

        if password == admin_password:
            session['admin_logged_in'] = True
            session['last_activity'] = datetime.now().timestamp()
            session['login_ip'] = request.remote_addr
        else:
            return _render_admin(
                error="密码错误！", 
                logged_in=False
            )

    # 处理登出
    if request.args.get('action') == 'logout':
        session.clear()
        return _render_admin(logged_in=False)

    # 检查登录状态
    if not is_logged_in():
        return _render_admin(logged_in=False)

    # 处理凭证更新（4个字段）
    message = None
    message_type = None
    active_tab = request.args.get('tab', 'orders')
    if active_tab not in ('orders', 'credentials', 'fee', 'branches', 'shoplazza_monitor'):
        active_tab = 'orders'
    if request.method == 'POST' and request.form.get('action') in ('update_credentials', 'update_payment_provider'):
        active_tab = 'credentials'
        provider_code = request.form.get('provider_code') or 'diandianpay'
        provider = get_payment_provider(provider_code)
        provider_fields = [f.get('name') for f in provider.credential_fields if f.get('name')]
        new_data = {field: request.form.get(field, '').strip() for field in provider_fields}

        # 基本格式校验（仅对非空字段）；空字段表示保留原值。
        errors = []
        if new_data.get('private_key') and not new_data['private_key'].startswith('-----BEGIN'):
            # 接受原始base64格式（无PEM头），自动补齐
            if 'PRIVATE KEY' not in new_data['private_key']:
                body = new_data['private_key'].replace('\n', '').replace(' ', '')
                lines = ['-----BEGIN PRIVATE KEY-----']
                for i in range(0, len(body), 64):
                    lines.append(body[i:i+64])
                lines.append('-----END PRIVATE KEY-----')
                new_data['private_key'] = '\n'.join(lines)

        if errors:
            message = '；'.join(errors)
            message_type = 'error'
        else:
            try:
                _, updated_fields = save_provider_credentials(
                    provider.code,
                    new_data,
                    enabled=request.form.get('enabled', '1') == '1',
                    updated_by='admin',
                )
            except ValueError as e:
                message = f'❌ {e}'
                message_type = 'error'
            else:

                # 记录审计日志（对每个已更新字段生成哈希指纹）
                fingerprints = [
                    f'{f}:{credential_fingerprint(v)[7:]}'
                    for f, v in new_data.items() if v and f != 'merchant_id'
                ]
                audit = CredentialAudit(
                    action='UPDATE_PAYMENT_PROVIDER',
                    merchant_id=new_data.get('merchant_id') or get_credentials().get('merchant_id', ''),
                    key_fingerprint=' | '.join(fingerprints) if fingerprints else '',
                    changed_by='admin',
                    ip_address=request.remote_addr,
                    notes=f'provider={provider.code}; 已更新字段: {", ".join(updated_fields)}'
                )
                db.session.add(audit)
                db.session.commit()

                updated_note = ", ".join(updated_fields) if updated_fields else '仅状态'
                message = f'✅ {provider.name} 支付配置已保存并立即生效（已更新: {updated_note}）'
                message_type = 'success'

    # ===== 分部 CRUD =====
    if request.method == 'POST' and request.form.get('action') == 'test_shoplazza':
        active_tab = 'branches'
        try:
            from shoplazza_client import test_connection
            bid = int(request.form.get('branch_id', 0))
            b = get_branch_by_id(bid)
            if not b:
                raise ValueError('分部不存在')
            ok, detail = test_connection(b)
            if ok:
                db.session.commit()
            message = ('✅ ' if ok else '❌ ') + detail
            message_type = 'success' if ok else 'error'
        except (ValueError, TypeError) as e:
            message = f'❌ {e}'
            message_type = 'error'

    if request.method == 'POST' and request.form.get('action') == 'bind_shoplazza':
        active_tab = 'branches'
        try:
            from shoplazza_client import bind_checkout_integration
            bid = int(request.form.get('branch_id', 0))
            b = get_branch_by_id(bid)
            if not b:
                raise ValueError('分部不存在')
            proto = request.headers.get('X-Forwarded-Proto') or request.scheme or 'https'
            host = request.headers.get('X-Forwarded-Host') or request.host
            if host.endswith('.trycloudflare.com'):
                proto = 'https'
            base = f'{proto}://{host}'.rstrip('/')
            version = int(time.time())
            script_src = base + f'/b/{b.slug}/shoplazza-cart.js?v={version}'
            checkout_start = base + f'/b/{b.slug}/checkout-start'
            ok, detail = bind_checkout_integration(b, script_src, checkout_start)
            if not ok:
                b.shoplazza_script_status = 'error'
            audit = CredentialAudit(
                action='BIND_SHOPLAZZA', merchant_id='',
                key_fingerprint=f'branch={b.slug}',
                changed_by='super_admin', ip_address=request.remote_addr,
                notes=detail
            )
            db.session.add(audit)
            db.session.commit()
            message = ('✅ ' if ok else '❌ ') + detail
            message_type = 'success' if ok else 'error'
        except (ValueError, TypeError) as e:
            message = f'❌ {e}'
            message_type = 'error'

    if request.method == 'POST' and request.form.get('action') == 'diagnose_shoplazza_theme':
        active_tab = 'branches'
        try:
            from shoplazza_client import diagnose_theme_integration
            bid = int(request.form.get('branch_id', 0))
            b = get_branch_by_id(bid)
            if not b:
                raise ValueError('分部不存在')
            detail = diagnose_theme_integration(b)
            audit = CredentialAudit(
                action='DIAGNOSE_SHOPLAZZA_THEME', merchant_id='',
                key_fingerprint=f'branch={b.slug}',
                changed_by='super_admin', ip_address=request.remote_addr,
                notes=detail[:4000]
            )
            db.session.add(audit)
            db.session.commit()
            message = '🧪 店匠主题诊断原始返回：\n' + detail
            message_type = 'success'
        except (ValueError, TypeError) as e:
            message = f'❌ {e}'
            message_type = 'error'

    if request.method == 'POST' and request.form.get('action') == 'deploy_shoplazza_extension':
        active_tab = 'branches'
        try:
            from shoplazza_client import branch_api_ready, get_branch_access_token
            bid = int(request.form.get('branch_id', 0))
            b = get_branch_by_id(bid)
            if not b:
                raise ValueError('分部不存在')
            if b.branch_type != 'shoplazza':
                raise ValueError('只有店匠分部可以部署 Checkout Extension')
            if not b.active:
                raise ValueError('分部已停用，不能部署 Checkout Extension')
            if b.shoplazza_extension_status == 'deploying':
                started_at = getattr(b, 'shoplazza_extension_started_at', None)
                if started_at and datetime.utcnow() - started_at < timedelta(minutes=20):
                    raise ValueError('Checkout Extension 正在部署中，请稍后刷新查看结果')
            if not branch_api_ready(b):
                raise ValueError('请先保存店铺域名和 Token，并确认店匠连接可用')
            extension_source = _render_checkout_extension_source(b)
            token = get_branch_access_token(b) or ''
            public_base_url = _public_base_url_from_request()
            b.shoplazza_extension_status = 'deploying'
            b.shoplazza_extension_started_at = datetime.utcnow()
            b.shoplazza_extension_last_log = (
                '部署任务已启动。\n'
                f'Project: {_checkout_extension_project_dir(current_app, b)}\n'
                f'Source: {public_base_url}/b/{b.slug}/shoplazza-checkout-extension.js\n'
                'Command: shoplazza app deploy --path <project>\n'
            )
            audit = CredentialAudit(
                action='START_SHOPLAZZA_CHECKOUT_EXTENSION_DEPLOY',
                merchant_id='',
                key_fingerprint=f'branch={b.slug}',
                changed_by='super_admin',
                ip_address=request.remote_addr,
                notes=b.shoplazza_extension_last_log[:4000],
            )
            db.session.add(audit)
            db.session.commit()
            app_obj = current_app._get_current_object()
            threading.Thread(
                target=_run_checkout_extension_deploy_job,
                args=(app_obj, b.id, public_base_url, extension_source, token),
                daemon=True,
            ).start()
            message = f'✅ Checkout Extension 部署任务已启动：{b.name}。请稍后刷新查看状态/日志。'
            message_type = 'success'
        except (ValueError, TypeError) as e:
            message = f'❌ {e}'
            message_type = 'error'

    if request.method == 'POST' and request.form.get('action') == 'unbind_shoplazza':
        active_tab = 'branches'
        try:
            from shoplazza_client import unbind_checkout_script
            bid = int(request.form.get('branch_id', 0))
            b = get_branch_by_id(bid)
            if not b:
                raise ValueError('分部不存在')
            ok, detail = unbind_checkout_script(b)
            audit = CredentialAudit(
                action='UNBIND_SHOPLAZZA', merchant_id='',
                key_fingerprint=f'branch={b.slug}',
                changed_by='super_admin', ip_address=request.remote_addr,
                notes=detail
            )
            db.session.add(audit)
            db.session.commit()
            message = ('✅ ' if ok else '❌ ') + detail
            message_type = 'success' if ok else 'error'
        except (ValueError, TypeError) as e:
            message = f'❌ {e}'
            message_type = 'error'

    if request.method == 'POST' and request.form.get('action') == 'create_branch':
        active_tab = 'branches'
        try:
            from shoplazza_client import parse_shoplazza_form
            bt = request.form.get('branch_type', 'standard')
            sf = parse_shoplazza_form(request.form) if bt == 'shoplazza' else None
            h5_fields = {
                'h5_notify_url': request.form.get('h5_notify_url', ''),
                'h5_return_url': request.form.get('h5_return_url', ''),
            } if bt == 'h5_app' else None
            b = create_branch(
                slug=request.form.get('slug', ''),
                name=request.form.get('name', ''),
                password=request.form.get('password', ''),
                fee_rate_pct=request.form.get('fee_rate_pct', '0'),
                branch_type=bt,
                payment_provider_code=request.form.get('payment_provider_code', ''),
                shoplazza_fields=sf,
                h5_fields=h5_fields,
            )
            logo_url = _save_branch_logo_upload(request.files.get('branch_logo_file'), b.slug) or _clean_branch_logo_url(request.form.get('branch_logo_url', ''))
            if logo_url:
                b.branch_logo_url = logo_url
            audit = CredentialAudit(
                action='CREATE_BRANCH', merchant_id='',
                key_fingerprint=f'branch={b.slug}',
                changed_by='super_admin', ip_address=request.remote_addr,
                notes=f'创建分部 {b.slug} ({b.name}) 费率 {b.fee_rate_pct}%'
            )
            db.session.add(audit)
            db.session.commit()
            message = f'✅ 分部已创建：{b.name}（slug={b.slug}）。支付链接：/b/{b.slug}/，后台：/b/{b.slug}/admin'
            if b.branch_type == 'h5_app':
                message += f'。H5 App ID：{b.h5_app_id}；Secret：{get_h5_app_secret(b)}（只显示一次，请保存）'
            message_type = 'success'
        except ValueError as e:
            message = f'❌ {e}'
            message_type = 'error'

    if request.method == 'POST' and request.form.get('action') == 'delete_branch':
        active_tab = 'branches'
        try:
            bid = int(request.form.get('branch_id', 0))
            b = get_branch_by_id(bid)
            if not b:
                raise ValueError('分部不存在')
            slug = b.slug
            name = b.name
            stats = delete_branch(bid)
            audit = CredentialAudit(
                action='DELETE_BRANCH', merchant_id='',
                key_fingerprint=f'branch={slug}',
                changed_by='super_admin', ip_address=request.remote_addr,
                notes=(
                    f'删除分部 {slug} ({name}); '
                    f'保留订单 {stats.get("orders_retained", 0)}；'
                    f'清理 checkout={stats.get("checkout_sessions_deleted", 0)}, '
                    f'cart={stats.get("cart_sessions_deleted", 0)}, '
                    f'h5={stats.get("h5_sessions_deleted", 0)}, '
                    f'notif={stats.get("h5_notifications_deleted", 0)}, '
                    f'events={stats.get("script_events_deleted", 0)}'
                )
            )
            db.session.add(audit)
            db.session.commit()
            message = f'✅ 已删除分部 {name}（slug={slug}）。历史订单保留为无分部/历史直收。'
            message_type = 'success'
        except (ValueError, TypeError) as e:
            db.session.rollback()
            message = f'❌ {e}'
            message_type = 'error'

    if request.method == 'POST' and request.form.get('action') in ('update_branch', 'save_test_shoplazza'):
        active_tab = 'branches'
        try:
            bid = int(request.form.get('branch_id', 0))
            fields = {}
            for k in ('name', 'fee_rate_pct'):
                v = request.form.get(k)
                if v is not None and v != '':
                    fields[k] = v
            if request.form.get('password'):
                fields['password'] = request.form.get('password')
            if request.form.get('active') is not None:
                fields['active'] = request.form.get('active') == '1'
            if request.form.get('branch_type'):
                fields['branch_type'] = request.form.get('branch_type')
            if request.form.get('payment_provider_code') is not None:
                fields['payment_provider_code'] = request.form.get('payment_provider_code')
            bt = fields.get('branch_type')
            bid_preview = int(request.form.get('branch_id', 0))
            b_preview = get_branch_by_id(bid_preview)
            if bt == 'shoplazza' or (b_preview and b_preview.branch_type == 'shoplazza'):
                from shoplazza_client import parse_shoplazza_form
                fields['shoplazza_fields'] = parse_shoplazza_form(request.form)
            if bt == 'h5_app' or (b_preview and b_preview.branch_type == 'h5_app'):
                fields['h5_fields'] = {
                    'h5_notify_url': request.form.get('h5_notify_url', ''),
                    'h5_return_url': request.form.get('h5_return_url', ''),
                }
                fields['h5_reset_secret'] = request.form.get('h5_reset_secret') == '1'
            b = update_branch(bid, **fields)
            uploaded_logo = _save_branch_logo_upload(request.files.get('branch_logo_file'), b.slug)
            if request.form.get('clear_branch_logo') == '1':
                b.branch_logo_url = None
            elif uploaded_logo:
                b.branch_logo_url = uploaded_logo
            else:
                raw_logo_url = (request.form.get('branch_logo_url', '') or '').strip()
                if raw_logo_url:
                    b.branch_logo_url = _clean_branch_logo_url(raw_logo_url)
            audit = CredentialAudit(
                action='UPDATE_BRANCH', merchant_id='',
                key_fingerprint=f'branch={b.slug}',
                changed_by='super_admin', ip_address=request.remote_addr,
                notes=f'更新分部 {b.slug}: ' + ','.join(fields.keys())
            )
            db.session.add(audit)
            if request.form.get('action') == 'save_test_shoplazza':
                from shoplazza_client import test_connection
                ok, detail = test_connection(b)
                message = f'✅ 已保存分部 {b.name}；' + (('✅ ' if ok else '❌ ') + detail)
                message_type = 'success' if ok else 'error'
            else:
                message = f'✅ 分部 {b.name} 已更新'
                if b.branch_type == 'h5_app' and fields.get('h5_reset_secret'):
                    message += f'；新 Secret：{get_h5_app_secret(b)}（只显示一次，请保存）'
                message_type = 'success'
            db.session.commit()
        except (ValueError, TypeError) as e:
            message = f'❌ {e}'
            message_type = 'error'

    # 处理手续费率更新
    if request.method == 'POST' and request.form.get('action') == 'update_fee_rate':
        active_tab = 'fee'
        try:
            new_rate = save_fee_rate_pct(request.form.get('fee_rate_pct', '0'))
            audit = CredentialAudit(
                action='UPDATE_FEE_RATE',
                merchant_id=get_credentials().get('merchant_id', ''),
                key_fingerprint=f'fee_rate_pct={new_rate}',
                changed_by='admin',
                ip_address=request.remote_addr,
                notes=f'手续费率更新为 {new_rate}%'
            )
            db.session.add(audit)
            db.session.commit()
            message = f'✅ 手续费率已保存：{new_rate}%（立即生效）'
            message_type = 'success'
        except ValueError as e:
            message = f'❌ {e}'
            message_type = 'error'

    # 获取查询参数
    search = (request.args.get('search', '') or '').strip()
    last4 = (request.args.get('last4', '') or '').strip()
    email = (request.args.get('email', '') or '').strip()
    status_filter = request.args.get('status', '')
    branch_filter = (request.args.get('branch', '') or '').strip()
    start_date = (request.args.get('start_date', '') or '').strip()
    end_date = (request.args.get('end_date', '') or '').strip()
    min_amount = (request.args.get('min_amount', '') or '').strip()
    max_amount = (request.args.get('max_amount', '') or '').strip()
    page = request.args.get('page', 1, type=int)
    requested_per_page = request.args.get('per_page', 20, type=int)
    per_page = requested_per_page if requested_per_page in (20, 50, 100) else 20

    # 构建查询
    query = PaymentOrder.query

    if search:
        query = query.filter(PaymentOrder.merchant_order_id.ilike(f'%{search}%'))
    if last4:
        # 只取末 4 位数字精确匹配
        digits = ''.join(c for c in last4 if c.isdigit())[-4:]
        if digits:
            query = query.filter(PaymentOrder.card_last4 == digits)
    if email:
        query = query.filter(PaymentOrder.customer_email.ilike(f'%{email}%'))
    if status_filter:
        query = query.filter(PaymentOrder.status == status_filter)
    if branch_filter:
        if branch_filter == 'hq':
            query = query.filter(PaymentOrder.branch_id.is_(None))
        else:
            try:
                query = query.filter(PaymentOrder.branch_id == int(branch_filter))
            except ValueError:
                pass
    # 日期范围（YYYY-MM-DD，闭区间）
    try:
        if start_date:
            sd = datetime.strptime(start_date, '%Y-%m-%d')
            query = query.filter(PaymentOrder.created_at >= sd)
        if end_date:
            ed = datetime.strptime(end_date, '%Y-%m-%d')
            query = query.filter(PaymentOrder.created_at < ed + timedelta(days=1))
    except ValueError:
        pass
    # 金额范围（美元，转为 cents；防 NaN/Inf/溢出）
    def _to_cents(s):
        try:
            v = float(s)
            if not (v == v) or v in (float('inf'), float('-inf')):
                return None
            return max(0, min(10**12, int(v * 100)))
        except (ValueError, TypeError, OverflowError):
            return None
    mn, mx = _to_cents(min_amount), _to_cents(max_amount)
    if mn is not None:
        query = query.filter(PaymentOrder.amount_cents >= mn)
    if mx is not None:
        query = query.filter(PaymentOrder.amount_cents <= mx)

    # 分页
    orders = query.order_by(desc(PaymentOrder.created_at)).paginate(
        page=page, per_page=per_page, error_out=False
    )

    # 用于分页链接保留所有筛选参数（剔除 page）
    from urllib.parse import urlencode
    filter_qs = urlencode({k: v for k, v in {
        'search': search, 'last4': last4, 'email': email, 'status': status_filter,
        'branch': branch_filter, 'start_date': start_date, 'end_date': end_date,
        'min_amount': min_amount, 'max_amount': max_amount,
        'per_page': per_page if per_page != 20 else '',
    }.items() if v})

    # 统计数据（全部基于当前筛选结果；若用户选了 status，子统计也会被限制 —— 预期行为）
    total_orders = query.with_entities(func.count(PaymentOrder.id)).scalar() or 0
    success_orders = query.with_entities(func.count(PaymentOrder.id)).filter(
        PaymentOrder.status == 'SUCCEEDED'
    ).scalar() or 0
    failed_orders = query.with_entities(func.count(PaymentOrder.id)).filter(
        PaymentOrder.status.in_(['FAILED', 'VALIDATION_ERROR', 'CARD_DECLINED'])
    ).scalar() or 0
    pending_orders = query.with_entities(func.count(PaymentOrder.id)).filter(
        PaymentOrder.status == 'PENDING'
    ).scalar() or 0

    success_amount = query.with_entities(func.sum(PaymentOrder.amount_cents)).filter(
        PaymentOrder.status == 'SUCCEEDED'
    ).scalar() or 0
    failed_amount = query.with_entities(func.sum(PaymentOrder.amount_cents)).filter(
        PaymentOrder.status.in_(['FAILED', 'VALIDATION_ERROR', 'CARD_DECLINED'])
    ).scalar() or 0
    fee_total = query.with_entities(func.sum(PaymentOrder.fee_amount_cents)).filter(
        PaymentOrder.status == 'SUCCEEDED'
    ).scalar() or 0
    base_total = query.with_entities(func.sum(PaymentOrder.base_amount_cents)).filter(
        PaymentOrder.status == 'SUCCEEDED'
    ).scalar() or 0

    stats = {
        'total_orders': total_orders,
        'success_orders': success_orders,
        'failed_orders': failed_orders,
        'pending_orders': pending_orders,
        'success_amount': success_amount / 100,
        'failed_amount': failed_amount / 100,
        'fee_total': fee_total / 100,
        'base_total': base_total / 100,
    }

    # 获取当前凭证（4个字段，脱敏显示）
    current_creds = get_credentials()
    masked_creds = {
        'merchant_id': current_creds['merchant_id'] or '(未设置)',
        'merchant_secret': mask_credential(current_creds['merchant_secret']),
        'private_key': mask_credential(current_creds['private_key'], head=30, tail=10),
        'platform_public_key': mask_credential(current_creds['platform_public_key'], head=30, tail=10),
    }

    # 获取审计日志
    audits = CredentialAudit.query.order_by(desc(CredentialAudit.created_at)).limit(10).all()

    branches = list_branches()
    from shoplazza_monitor import script_stats_for_branches
    shoplazza_script_stats = script_stats_for_branches(branches, hours=24)
    monitor_hours = request.args.get('monitor_hours', request.args.get('hours', 24), type=int)
    monitor_branch = (request.args.get('monitor_branch') or '').strip()
    monitor_event = (request.args.get('monitor_event') or '').strip()
    monitor_page = max(1, request.args.get('monitor_page', 1, type=int) or 1)
    monitor_error_page = max(1, request.args.get('monitor_error_page', 1, type=int) or 1)
    shoplazza_monitor_data = _shoplazza_monitor_data(
        branches,
        hours=monitor_hours,
        branch_id=monitor_branch,
        event_filter=monitor_event,
        page=monitor_page,
        error_page=monitor_error_page,
    )

    return _render_admin(
        logged_in=True,
        orders=orders,
        stats=stats,
        search=search,
        status_filter=status_filter,
        masked_creds=masked_creds,
        audits=audits,
        fee_rate_pct=get_fee_rate_pct(),
        fee_rate_max=FEE_RATE_MAX_PCT,
        branches=branches,
        payment_providers=list_payment_providers(),
        provider_credentials=provider_credential_statuses(),
        branch_order_counts=_branch_order_counts(),
        last4=last4,
        email=email,
        branch_filter=branch_filter,
        start_date=start_date,
        end_date=end_date,
        min_amount=min_amount,
        max_amount=max_amount,
        per_page=per_page,
        filter_qs=filter_qs,
        message=message,
        message_type=message_type,
        active_tab=active_tab,
        shoplazza_script_stats=shoplazza_script_stats,
        shoplazza_monitor_data=shoplazza_monitor_data,
        gateway_diagnostic=gateway_diagnostic,
        shoplazza_writeback_diagnostic=shoplazza_writeback_diagnostic,
    )


def _branch_order_counts():
    rows = db.session.query(
        PaymentOrder.branch_id, func.count(PaymentOrder.id)
    ).filter(PaymentOrder.branch_id.isnot(None)).group_by(PaymentOrder.branch_id).all()
    return {bid: cnt for bid, cnt in rows}


SHOPLAZZA_EVENT_LABELS = {
    'load': ('脚本加载', '店铺页面加载了 shoplazza-cart.js。'),
    'cart_hooks_installed': ('购物车接口 Hook 已安装', '已监听 fetch/XHR 购物车变化。'),
    'spz_cart_hook_installed': ('spz-cart Hook 已安装', '已准备拦截店匠 spz-cart.checkout。'),
    'nav_guard_installed': ('导航防漏跳已安装', '已拦截 /checkout 跳转、history、window.open 和表单提交。'),
    'pointer_match': ('Pointer 命中结账按钮', '触摸/鼠标按下时识别到结账按钮。'),
    'click_match': ('Click 命中结账按钮', '点击事件识别到结账按钮。'),
    'submit_match': ('表单提交命中', '原生 checkout 表单提交被识别。'),
    'form_submit_match': ('表单 handler 命中', '被标记的 checkout form submit 被拦截。'),
    'document_submit_match': ('全局 submit 命中', '捕获阶段拦截到 checkout 表单提交。'),
    'spz_cart_checkout': ('spz-cart.checkout 命中', '店匠组件 checkout 方法被 hook。'),
    'intercept': ('开始拦截', '已阻止原生结账并进入自定义结账流程。'),
    'cart_read': ('读取购物车完成', '已从官方 Cart API/缓存读取购物车。'),
    'cart_session_checkout': ('购物车会话同步', '点击结账时同步服务端 cart session。'),
    'cart_session_error': ('购物车会话同步失败', '同步服务端 cart session 失败，需看 detail。'),
    'session_start': ('创建 checkout session', '开始创建我们的收银 session。'),
    'session_ok': ('Session 创建成功', '后端已创建 checkout session。'),
    'session_direct_error': ('Session 创建失败', '创建 checkout session 失败，可能导致未跳转。'),
    'session_direct_redirect': ('直跳收银页', '已跳转到我们的收银页。'),
    'session_redirect': ('按 cart session 跳转', '通过 cart_session 跳转到 checkout-start。'),
    'session_redirect_proxy': ('App Proxy 跳转', '通过 App Proxy 跳转到 checkout-start。'),
    'start_redirect': ('表单兜底跳转', '通过隐藏表单跳转 checkout-start。'),
    'checkout_page_recover': ('原生页恢复', '已经漏到原生 checkout，脚本尝试拉回。'),
    'checkout_intercept_recovered': ('拦截保护恢复', '页面返回或卡住后重新挂载 checkout 拦截器；不等于已经漏到原生 checkout。'),
    'checkout_inflight_stale_recovered': ('重复点击保护恢复', '上一次结账跳转超过等待时间后，允许客户重新点击。'),
    'redirect_stalled': ('跳转卡住', '已发起跳转但页面未离开。'),
    'redirect_slow': ('跳转较慢', '已静默重试跳转；通常是浏览器/App Proxy/内置 WebView 导航较慢。'),
}


def _shoplazza_event_label(event: str) -> dict:
    title, desc = SHOPLAZZA_EVENT_LABELS.get(event, (event or '-', '未归类事件，查看 detail/href 判断。'))
    return {'title': title, 'description': desc}


def _shoplazza_monitor_data(branches, hours: int = 24, branch_id: str = '', event_filter: str = '', page: int = 1, error_page: int = 1) -> dict:
    from shoplazza_monitor import script_stats_for_branches, ERROR_EVENTS
    from urllib.parse import urlencode

    hours = max(1, min(int(hours or 24), 168))
    page = max(1, int(page or 1))
    error_page = max(1, int(error_page or 1))
    per_page = 30
    shoplazza_branches = [b for b in branches if getattr(b, 'branch_type', '') == 'shoplazza']
    branch_map = {b.id: b for b in shoplazza_branches}
    selected_branch_id = None
    try:
        selected_branch_id = int(branch_id) if branch_id else None
    except (TypeError, ValueError):
        selected_branch_id = None

    base_query = CheckoutScriptEvent.query.filter(
        CheckoutScriptEvent.created_at >= datetime.utcnow() - timedelta(hours=hours)
    )
    if selected_branch_id:
        base_query = base_query.filter(CheckoutScriptEvent.branch_id == selected_branch_id)
    else:
        base_query = base_query.filter(CheckoutScriptEvent.branch_id.in_(branch_map.keys() or [-1]))
    if event_filter:
        base_query = base_query.filter(CheckoutScriptEvent.event == event_filter)

    recent_total = base_query.with_entities(func.count(CheckoutScriptEvent.id)).scalar() or 0
    recent_pages = max(1, (recent_total + per_page - 1) // per_page)
    if page > recent_pages:
        page = recent_pages
    recent_events = base_query.order_by(CheckoutScriptEvent.created_at.desc()).offset((page - 1) * per_page).limit(per_page).all()

    error_query = base_query.filter(CheckoutScriptEvent.event.in_(ERROR_EVENTS))
    error_total = error_query.with_entities(func.count(CheckoutScriptEvent.id)).scalar() or 0
    error_pages = max(1, (error_total + per_page - 1) // per_page)
    if error_page > error_pages:
        error_page = error_pages
    error_events = error_query.order_by(
        CheckoutScriptEvent.created_at.desc()
    ).offset((error_page - 1) * per_page).limit(per_page).all()
    distinct_events = [
        row[0] for row in db.session.query(CheckoutScriptEvent.event)
        .filter(CheckoutScriptEvent.created_at >= datetime.utcnow() - timedelta(hours=hours))
        .filter(CheckoutScriptEvent.branch_id.in_(branch_map.keys() or [-1]))
        .group_by(CheckoutScriptEvent.event)
        .order_by(CheckoutScriptEvent.event.asc())
        .all()
    ]
    stats = script_stats_for_branches(shoplazza_branches, hours=hours)
    if selected_branch_id:
        stats = {selected_branch_id: stats.get(selected_branch_id, {})}
    qs_base = urlencode({
        'tab': 'shoplazza_monitor',
        'monitor_hours': hours,
        'monitor_branch': str(selected_branch_id or ''),
        'monitor_event': event_filter or '',
    })

    return {
        'hours': hours,
        'branch_id': str(selected_branch_id or ''),
        'event_filter': event_filter,
        'branches': shoplazza_branches,
        'branch_map': branch_map,
        'stats': stats,
        'recent_events': recent_events,
        'error_events': error_events,
        'recent_total': recent_total,
        'recent_page': page,
        'recent_pages': recent_pages,
        'error_total': error_total,
        'error_page': error_page,
        'error_pages': error_pages,
        'per_page': per_page,
        'qs_base': qs_base,
        'distinct_events': distinct_events,
        'event_labels': SHOPLAZZA_EVENT_LABELS,
        'label': _shoplazza_event_label,
    }


@admin_bp.route('/admin/unlock-view', methods=['POST'])
def unlock_view():
    """用操作码解锁本次会话的敏感数据查看权限（有效 30 分钟）。"""
    if not is_logged_in():
        return jsonify({'ok': False, 'error': '未登录'}), 401
    from crypto_utils import verify_view_code
    code = (request.get_json(silent=True) or {}).get('code', '')
    if not verify_view_code(code):
        return jsonify({'ok': False, 'error': '操作码错误'}), 403
    session['view_unlocked_until'] = datetime.now().timestamp() + 1800  # 30 分钟
    return jsonify({'ok': True, 'unlocked_until': session['view_unlocked_until']})


def _view_is_unlocked():
    until = session.get('view_unlocked_until', 0)
    return datetime.now().timestamp() < until


def gateway_diagnostic(order) -> str:
    """Human-readable gateway validation detail for admin order lists."""
    if not order:
        return ''
    base_lines = [
        line for line in str(order.error_details or '').splitlines()
        if not line.strip().lower().startswith('shoplazza writeback failed:')
    ]
    base = ('\n'.join(base_lines) or order.result_message or '').strip()
    flow = payment_flow_diagnostic(order)
    prefix = flow.get('summary') if flow and flow.get('attention') else ''
    raw = (order.gateway_response_raw or '').strip()
    if not raw:
        if (order.result_code or '').upper() == 'VALIDATION_ERROR':
            message = base or 'Validation error occurred.（旧订单未保存网关原始返回，无法定位具体字段）'
            return f'{prefix} | {message}' if prefix else message
        return f'{prefix} | {base}' if prefix and base else (prefix or base)
    try:
        data = json.loads(raw)
    except (TypeError, ValueError):
        message = base or raw[:300]
        return f'{prefix} | {message}' if prefix else message

    details = []

    def walk(value, path=''):
        if len(details) >= 6:
            return
        if isinstance(value, dict):
            for key, item in value.items():
                key_s = str(key)
                low = key_s.lower()
                next_path = f'{path}.{key_s}' if path else key_s
                if low in ('field', 'param', 'parameter', 'path') and item:
                    details.append(f'{key_s}: {item}')
                elif low in ('message', 'error_message', 'reason', 'description', 'details') and isinstance(item, str) and item:
                    details.append(item)
                else:
                    walk(item, next_path)
        elif isinstance(value, list):
            for item in value[:6]:
                walk(item, path)

    walk(data)
    seen = []
    for detail in details:
        detail = str(detail).strip()
        if detail and detail not in seen and detail != base:
            seen.append(detail)
    if seen:
        message = (base + ' | ' if base else '') + '；'.join(seen[:3])
        return f'{prefix} | {message}' if prefix else message
    if (order.result_code or '').upper() == 'VALIDATION_ERROR':
        message = (base or 'Validation error occurred.') + '（网关未返回具体字段，请查看详情里的原始返回）'
        return f'{prefix} | {message}' if prefix else message
    return f'{prefix} | {base}' if prefix and base else (prefix or base)


def _order_gateway_raw(order) -> dict:
    if not order or not order.gateway_response_raw:
        return {}
    try:
        data = json.loads(order.gateway_response_raw)
        return data if isinstance(data, dict) else {}
    except (TypeError, ValueError):
        return {'raw': str(order.gateway_response_raw)[:2000]}


def _text_contains_gateway_decline_without_reference(order, raw: dict) -> bool:
    text = ' '.join([
        str(getattr(order, 'result_message', '') or ''),
        str(getattr(order, 'error_details', '') or ''),
        json.dumps(raw, ensure_ascii=False) if raw else '',
    ]).lower()
    return any(token in text for token in ('ht:-01', 'unusual activity', 'alternative card'))


def payment_flow_diagnostic(order) -> dict:
    """Explain whether a failed payment actually reached the processor."""
    if not order:
        return {}
    raw = _order_gateway_raw(order)
    stage = str(raw.get('provider_stage') or '').strip()
    gateway_reached = raw.get('gateway_reached') if isinstance(raw, dict) else None
    provider_order_id = (order.provider_order_id or '').strip()
    result_code = (order.result_code or '').upper()
    status = (order.status or '').upper()

    if status == 'SUCCEEDED' or result_code in ('SUCCEEDED', 'SUCCESS'):
        return {
            'attention': False,
            'summary': '支付成功，订单已完成。',
            'stage': stage or 'successful',
            'gateway_reached': True if gateway_reached is not False else gateway_reached,
            'provider_order_id': provider_order_id,
            'guidance': '成功订单不再按“未生成四方交易号”异常处理；如通道未返回交易号，仅保留在详情原始返回中用于核对。',
        }

    if stage == 'credential_validation_failed':
        return {
            'attention': True,
            'summary': '未提交到四方：收款通道配置未通过验证。',
            'stage': stage,
            'gateway_reached': False,
            'provider_order_id': provider_order_id,
            'guidance': '请检查该分部当前启用的支付通道 username/mdkey/API 地址。客户卡片本身还没有被四方处理。',
        }
    if stage in ('provider_request_failed', 'local_processing_exception'):
        return {
            'attention': True,
            'summary': '未确认到达四方：服务器提交支付时失败，四方后台通常不会有这笔交易。',
            'stage': stage,
            'gateway_reached': False,
            'provider_order_id': provider_order_id,
            'guidance': '按本地提交失败处理，优先检查服务器到四方接口的网络、DNS、超时和应用异常。',
        }
    if stage == 'local_provider_validation_failed':
        return {
            'attention': True,
            'summary': '未提交到四方：请求资料不完整或存在高风险兜底字段，已在本地拦截。',
            'stage': stage,
            'gateway_reached': False,
            'provider_order_id': provider_order_id,
            'guidance': '请查看原始诊断里的 provider_request_snapshot 和 normalization_notes，优先修正姓名、电话、邮箱、地址、州/邮编。',
        }
    if stage == 'provider_response_received':
        if provider_order_id:
            return {
                'attention': False,
                'summary': '已收到四方返回，并已记录四方交易号。',
                'stage': stage,
                'gateway_reached': True,
                'provider_order_id': provider_order_id,
                'guidance': '可用四方交易号去通道后台核对。',
            }
        return {
            'attention': True,
            'summary': '四方接口有返回，但未生成四方交易号。',
            'stage': stage,
            'gateway_reached': True,
            'provider_order_id': '',
            'guidance': '这类属于接口前置拒绝/未入交易列表，后台可能查不到正式交易单；请结合原始返回给四方核对。',
        }
    if provider_order_id:
        return {
            'attention': False,
            'summary': '已有四方交易号，说明支付请求进入过四方链路。',
            'stage': stage or 'legacy_with_provider_order_id',
            'gateway_reached': True,
            'provider_order_id': provider_order_id,
            'guidance': '可用四方交易号去通道后台核对。',
        }
    if status == 'FAILED' or result_code in ('FAILED', 'FAILURE', 'REQUEST_FAILED', 'UNKNOWN'):
        if _text_contains_gateway_decline_without_reference(order, raw):
            summary = '旧订单未记录四方交易号：不能按正式四方拒付判断。'
            guidance = '你在四方后台查不到时，应按未生成四方交易单/未确认到达四方处理；原始 HT:-01 仅保留用于排查。'
        else:
            summary = '失败订单没有四方交易号，未确认到达四方。'
            guidance = '请查看原始返回和服务器日志；若四方后台没有记录，按本地提交失败处理。'
        return {
            'attention': True,
            'summary': summary,
            'stage': stage or 'legacy_no_provider_order_id',
            'gateway_reached': False if result_code == 'REQUEST_FAILED' else None,
            'provider_order_id': '',
            'guidance': guidance,
        }
    return {
        'attention': False,
        'summary': '暂无支付链路异常诊断。',
        'stage': stage or '',
        'gateway_reached': gateway_reached,
        'provider_order_id': provider_order_id,
        'guidance': '',
    }


def shoplazza_writeback_diagnostic(order) -> str:
    if not order:
        return ''
    value = (getattr(order, 'shoplazza_writeback_error', None) or '').strip()
    if value:
        return value
    # Backward compatibility for old rows saved before the dedicated column.
    for line in str(order.error_details or '').splitlines():
        if line.strip().lower().startswith('shoplazza writeback failed:'):
            return line.strip()
    return ''


def gateway_error_details(order) -> str:
    if not order:
        return ''
    return '\n'.join(
        line for line in str(order.error_details or '').splitlines()
        if not line.strip().lower().startswith('shoplazza writeback failed:')
    ).strip()


@admin_bp.route('/admin/order/<int:order_id>/details', methods=['GET'])
def order_details(order_id):
    """返回某笔订单的敏感数据（要求本次会话已解锁）。"""
    if not is_logged_in():
        return jsonify({'ok': False, 'error': '未登录'}), 401
    if not _view_is_unlocked():
        return jsonify({'ok': False, 'error': 'locked', 'message': '请先输入操作码解锁'}), 403

    o = db.session.get(PaymentOrder, order_id)
    if not o:
        return jsonify({'ok': False, 'error': '订单不存在'}), 404

    from crypto_utils import decrypt_blob
    sensitive = decrypt_blob(o.sensitive_data_enc) if o.sensitive_data_enc else None
    gateway_response = _order_gateway_raw(o) if o.gateway_response_raw else None

    # 写入审计日志（谁、何时、查看了哪个订单）
    try:
        audit = CredentialAudit(
            action='VIEW_ORDER_DETAILS',
            merchant_id='',
            key_fingerprint=f'order_id:{order_id} mid:{o.merchant_order_id}',
            changed_by='admin',
            ip_address=request.remote_addr,
            notes=f'查看订单详情：{o.merchant_order_id}'
        )
        db.session.add(audit)
        db.session.commit()
    except Exception as e:
        print(f'audit log failed: {e}')
        db.session.rollback()

    return jsonify({
        'ok': True,
        'order': {
            'merchant_order_id': o.merchant_order_id,
            'created_at': o.created_at.strftime('%Y-%m-%d %H:%M:%S') if o.created_at else '',
            'currency': o.currency,
            'amount': f'{o.amount_cents / 100:.2f}',
            'base_amount': f'{(o.base_amount_cents or 0) / 100:.2f}' if o.base_amount_cents else '',
            'fee_amount': f'{(o.fee_amount_cents or 0) / 100:.2f}' if o.fee_amount_cents else '',
            'status': o.status,
            'result_code': o.result_code or '',
            'result_message': o.result_message or '',
            'card_last4': o.card_last4 or '',
            'customer_name': o.customer_name or '',
            'customer_email': o.customer_email or '',
            'error_details': gateway_error_details(o),
            'shoplazza_writeback_error': shoplazza_writeback_diagnostic(o),
            'payment_flow_diagnostic': payment_flow_diagnostic(o),
            'gateway_response_raw': gateway_response,
        },
        'sensitive': sensitive,
        'note': '⚠️ CVV 按 PCI-DSS 规定不存储，无法显示。',
    })


@admin_bp.route('/admin/test-credentials', methods=['POST'])
def test_credentials():
    """实时测试当前生效的凭证能否成功调用 diandianpay 网关。
    返回 JSON：{status: 'ok'|'auth_failed'|'signature_failed'|'unreachable', detail, http_code, gateway_code}
    """
    if not is_logged_in():
        return jsonify({'status': 'unauthorized', 'detail': '未登录'}), 401

    from app import generate_rsa_signature, DIANDIANPAY_API_URL
    import requests

    creds = get_credentials()
    merchant_id = creds.get('merchant_id') or ''
    private_key = creds.get('private_key') or ''

    if not merchant_id:
        return jsonify({'status': 'missing', 'detail': '商户ID未配置'})
    if not private_key:
        return jsonify({'status': 'missing', 'detail': '私钥未配置'})

    # 第一步：本地签名测试（payload 结构对齐真实支付接口，避免被业务层当成"字段缺失"误判）
    test_order_id = f'CREDTEST{int(time.time()*1000)}'
    test_payload = {
        'merchant_id': merchant_id,
        'env': {
            'terminal_type': 'WEB',
            'client_ip': '127.0.0.1',
            'browser_info': {'user_agent': 'CredentialTest/1.0'}
        },
        'order': {
            'merchant_order_id': test_order_id,
            'payment_amount': {'value': 100, 'currency': 'USD'},
            'payment_method': {
                'payment_data': {
                    'card_number': '4000000000000002',  # 测试卡号
                    'cvv': '123',
                    'expiry_month': '12',
                    'expiry_year': '30',
                    'card_holder_name': {
                        'first_name': 'Test',
                        'last_name': 'User',
                        'full_name': 'Test User'
                    },
                    'billing_address': {
                        'address1': '1 Test St',
                        'city': 'Test',
                        'state': 'TS',
                        'zip_code': '00000',
                        'country': 'US'
                    }
                }
            },
            'shipping': {
                'email': 'test@example.com',
                'phone': '0000000000'
            }
        },
        'redirect_url': ''
    }

    payload_json = json.dumps(test_payload, separators=(',', ':'), ensure_ascii=False)
    timestamp = str(int(time.time() * 1000))
    timezone = 'Asia/Shanghai'

    try:
        signature = generate_rsa_signature(merchant_id, timestamp, timezone, payload_json, private_key)
    except Exception as e:
        return jsonify({
            'status': 'signature_failed',
            'detail': f'❌ 私钥无法用于签名：{str(e)[:200]}。请检查私钥是否完整、是否真的是 RSA 私钥（不是公钥）。'
        })

    # 第二步：真实调用网关
    headers = {
        'Content-Type': 'application/json; charset=UTF-8',
        'signature': signature,
        'timestamp': timestamp,
        'timezone': timezone
    }

    try:
        resp = requests.post(
            DIANDIANPAY_API_URL,
            data=payload_json.encode('utf-8'),
            headers=headers,
            timeout=15
        )
    except requests.exceptions.Timeout:
        return jsonify({'status': 'unreachable', 'detail': '⚠️ 连接 diandianpay 超时（15秒），请稍后重试。'})
    except requests.exceptions.RequestException as e:
        return jsonify({'status': 'unreachable', 'detail': f'⚠️ 无法连接到支付网关：{type(e).__name__}'})

    # 第三步：解析响应判断是凭证问题还是其他问题
    http_code = resp.status_code
    try:
        body = resp.json()
    except Exception:
        body = {'_raw': resp.text[:300]}

    # 提取错误代码/消息
    err = body.get('error') if isinstance(body, dict) else None
    code = ''
    msg = ''
    if isinstance(err, dict):
        code = str(err.get('code', '')).upper()
        msg = str(err.get('message', ''))
    elif isinstance(body, dict):
        code = str(body.get('status', body.get('result_code', ''))).upper()
        msg = str(body.get('result_message', body.get('message', '')))

    combined = f'{code} {msg}'.upper()

    # 认证类错误关键词
    auth_keywords = [
        'SIGNATURE', 'UNAUTHORIZED', 'UNAUTHENTICATED', 'MERCHANT_NOT_FOUND',
        'INVALID_MERCHANT', 'ACCOUNT_UNAVAILABLE', 'FORBIDDEN', 'INVALID_KEY',
        'AUTH', 'TIMESTAMP', '签名', '商户'
    ]
    if http_code in (401, 403) or any(k in combined for k in auth_keywords):
        return jsonify({
            'status': 'auth_failed',
            'http_code': http_code,
            'gateway_code': code,
            'detail': f'❌ 凭证认证失败：网关返回 {code or http_code} - {msg or "请检查商户ID和私钥是否匹配"}'
        })

    # 走到这里说明签名和身份认证 OK，只是测试卡数据被业务层拒绝（这正是我们想看到的）
    return jsonify({
        'status': 'ok',
        'http_code': http_code,
        'gateway_code': code,
        'detail': f'✅ 凭证已打通！网关接受了签名（返回 {code or "ok"}：{msg or "测试卡被业务层拒绝是正常的"}）。可以正常处理真实支付。'
    })

