(function () {
    const slugMatch = window.location.pathname.match(/^\/b\/([a-z0-9-]{1,40})\b/);
    const pathBranchSlug = slugMatch ? slugMatch[1] : '';
    let activeBranchSlug = pathBranchSlug;
    let currentItems = [];
    let currentTotals = null;
    let currentCurrency = 'USD';
    let currentSessionId = '';
    let currentConfig = null;
    let pendingCustomerTimer = null;
    let pendingCustomerSignature = '';
    let checkoutPaymentInFlight = false;
    let checkoutExpired = false;

    function money(cents, currency) {
        if (cents == null || isNaN(cents)) return '-';
        return (currency || 'USD') + ' ' + (cents / 100).toFixed(2);
    }

    function isLocalPreview() {
        return ['127.0.0.1', 'localhost'].includes(window.location.hostname);
    }

    function sessionToken() {
        return new URLSearchParams(window.location.search).get('session') || '';
    }

    function fetchWithTimeout(url, options, timeoutMs) {
        const controller = new AbortController();
        const timer = setTimeout(() => controller.abort(), timeoutMs || 18000);
        const opts = Object.assign({}, options || {}, { signal: controller.signal });
        return fetch(url, opts).finally(() => clearTimeout(timer));
    }

    function ensureBridgeVerificationUrl(url, orderId) {
        try {
            const target = new URL(String(url || paymentVerifyBridgeUrl(orderId)), window.location.origin);
            if (target.pathname.indexOf('/payment-verify/') === 0) {
                target.searchParams.set('bridge', '1');
            }
            return target.pathname + target.search + target.hash;
        } catch (_) {
            return paymentVerifyBridgeUrl(orderId);
        }
    }

    function paymentReturnMode() {
        const mode = new URLSearchParams(window.location.search).get('payment_return') || '';
        return /^(success|failed|pending|status)$/i.test(mode) ? mode.toLowerCase() : '';
    }

    function paymentReturnOrderId() {
        const params = new URLSearchParams(window.location.search);
        if (!paymentReturnMode()) return '';
        return params.get('order') || params.get('merchant_order_id') || '';
    }

    function safeNavigationUrl(url) {
        try {
            const target = new URL(String(url || ''), window.location.origin);
            if (!/^https?:$/i.test(target.protocol)) return '';
            if (target.href === window.location.href) return '';
            return target.href;
        } catch (_) {
            return '';
        }
    }

    function browserEnvTag() {
        const ua = String(navigator.userAgent || '').toLowerCase();
        const ref = String(document.referrer || '').toLowerCase();
        const href = String(window.location.href || '').toLowerCase();
        if (ua.includes('tiktok') || ua.includes('musical_ly') || ua.includes('bytedance') || ua.includes('ttwebview') || href.includes('ttclid')) {
            return 'env=tiktok_webview';
        }
        if (ua.includes('fbav') || ua.includes('fban') || ua.includes('fb_iab') || ua.includes('instagram') || ref.includes('facebook') || href.includes('fbclid')) {
            return 'env=meta_webview';
        }
        if (ua.includes('crios') || ua.includes('chrome')) return 'env=chrome';
        if (ua.includes('safari')) return 'env=safari';
        return 'env=unknown';
    }

    function reportCheckoutEvent(event, detail) {
        try {
            const branch = activeBranchSlug || pathBranchSlug;
            if (!branch || !event) return;
            const trace = currentSessionId || sessionToken() || (Date.now() + '-' + Math.random().toString(36).slice(2, 8));
            const enriched = String(detail || '') + ' ' + browserEnvTag();
            const qs = new URLSearchParams({
                branch,
                event,
                detail: (trace + ' ' + enriched).slice(0, 300),
                href: window.location.href,
                t: String(Date.now())
            });
            const url = '/api/v1/checkout/script-event?' + qs.toString();
            if (navigator.sendBeacon && navigator.sendBeacon(url)) return;
            fetch(url, { method: 'GET', mode: 'no-cors', keepalive: true, credentials: 'omit' }).catch(() => {});
        } catch (_) {}
    }

    function normalizeItem(raw, index) {
        const qty = Math.max(1, parseInt(raw.qty || raw.quantity || 1, 10) || 1);
        const priceCents = Number.isFinite(Number(raw.price_cents))
            ? parseInt(raw.price_cents, 10)
            : Math.round(parseFloat(raw.price || raw.amount || 0) * 100);
        const compareAtCents = Number.isFinite(Number(raw.compare_at_price_cents || raw.compare_at_cents || raw.original_price_cents))
            ? parseInt(raw.compare_at_price_cents || raw.compare_at_cents || raw.original_price_cents, 10)
            : 0;
        const lineCents = Number.isFinite(Number(raw.line_cents))
            ? parseInt(raw.line_cents, 10)
            : Math.max(0, priceCents || 0) * qty;
        const originalLineCents = Number.isFinite(Number(raw.original_line_cents))
            ? parseInt(raw.original_line_cents, 10)
            : (compareAtCents > priceCents ? compareAtCents * qty : lineCents);
        return {
            id: raw.id || raw.variant_id || ('item-' + index),
            product_id: raw.product_id || raw.productId || '',
            product_handle: raw.product_handle || raw.handle || raw.productHandle || '',
            variant_id: raw.variant_id || raw.variantId || '',
            name: raw.name || raw.title || raw.product_title || 'Selected item',
            variant: raw.variant || raw.option || raw.sku || '',
            qty,
            price_cents: Math.max(0, priceCents || 0),
            compare_at_price_cents: Math.max(0, compareAtCents || 0),
            line_cents: Math.max(0, lineCents || 0),
            original_line_cents: Math.max(0, originalLineCents || 0),
            discount_cents: Math.max(0, parseInt(raw.discount_cents || (originalLineCents - lineCents), 10) || 0),
            image: raw.image || raw.image_url || ''
        };
    }

    function parseCartItems(options) {
        const allowPreview = !options || options.allowPreview !== false;
        const params = new URLSearchParams(window.location.search);
        const rawItems = params.get('items') || params.get('cart');
        if (rawItems) {
            try {
                const decoded = rawItems.trim().startsWith('[')
                    ? rawItems
                    : decodeURIComponent(rawItems);
                const parsed = JSON.parse(decoded);
                if (Array.isArray(parsed)) return parsed.map(normalizeItem);
            } catch (e) {
                // Also support a compact format:
                // items=Name|2|129.00|https://image,Name2|1|89.00
                const compact = rawItems.split(',').map((part, i) => {
                    const [name, qty, price, image] = part.split('|');
                    return normalizeItem({ name, qty, price, image }, i);
                }).filter(item => item.name && item.name !== 'Selected item');
                if (compact.length) return compact;
            }
        }

        const productName = params.get('product') || params.get('name');
        if (productName) {
            return [normalizeItem({
                name: productName,
                qty: params.get('qty') || 1,
                price: params.get('price') || params.get('amount') || 0,
                image: params.get('image') || ''
            }, 0)];
        }

        if (allowPreview && isLocalPreview()) {
            return [
                normalizeItem({
                    name: 'Peptila Recovery Peptide',
                    variant: '30 ml / Clinical grade',
                    qty: 1,
                    price_cents: 12900
                }, 0),
                normalizeItem({
                    name: 'Peptila Repair Complex',
                    variant: '60 capsules',
                    qty: 2,
                    price_cents: 8900
                }, 1)
            ];
        }
        return [];
    }

    function checkoutRequestItems() {
        return parseCartItems({ allowPreview: false }).map(item => ({
            product_id: item.product_id,
            variant_id: item.variant_id,
            qty: item.qty
        })).filter(item => item.variant_id && (item.product_id || item.product_handle));
    }

    function checkoutPayloadItems() {
        const requestItems = checkoutRequestItems();
        if (requestItems.length) return requestItems;
        return currentItems.map(item => ({
            product_id: item.product_id,
            variant_id: item.variant_id,
            qty: item.qty
        })).filter(item => item.variant_id && (item.product_id || item.product_handle));
    }

    function itemMedia(item) {
        if (item.image) {
            return `<img src="${escapeHtml(item.image)}" alt="">`;
        }
        return `<svg viewBox="0 0 68 68" width="68" height="68" aria-hidden="true">
            <defs>
              <linearGradient id="g-${escapeHtml(item.id)}" x1="0" y1="0" x2="1" y2="1">
                <stop offset="0" stop-color="#fffaf0"/>
                <stop offset="1" stop-color="#d6cab7"/>
              </linearGradient>
            </defs>
            <rect width="68" height="68" fill="url(#g-${escapeHtml(item.id)})"/>
            <circle cx="34" cy="34" r="17" fill="none" stroke="#7f725f" stroke-width="1.4"/>
            <path d="M24 37c6-9 14-9 20 0" fill="none" stroke="#7f725f" stroke-width="1.4" stroke-linecap="round"/>
        </svg>`;
    }

    function renderCartItems(items, currency) {
        if (!items.length) {
            return `<div class="empty-bag">
                <strong>Your cart is waiting</strong>
                <div style="margin-top:6px;">Products selected on the store will appear here with quantity and verified totals.</div>
            </div>`;
        }
        return items.map(item => {
            const lineCents = Number.isFinite(Number(item.line_cents)) ? Number(item.line_cents) : item.price_cents * item.qty;
            const originalLineCents = Number.isFinite(Number(item.original_line_cents)) ? Number(item.original_line_cents) : lineCents;
            const hasDiscount = originalLineCents > lineCents;
            return `
            <div class="summary-item">
                <div class="item-media">
                    ${itemMedia(item)}
                    <span class="item-qty">${item.qty}</span>
                </div>
                <div>
                    <div class="item-name">${escapeHtml(item.name)}</div>
                    ${item.variant ? `<div class="item-meta">${escapeHtml(item.variant)}</div>` : ''}
                </div>
                <div class="item-price">
                    ${hasDiscount ? `<div class="item-compare">${money(originalLineCents, currency)}</div>` : ''}
                    <div>${money(lineCents, currency)}</div>
                    ${hasDiscount ? `<div class="item-save">Save ${money(originalLineCents - lineCents, currency)}</div>` : ''}
                </div>
            </div>
        `;
        }).join('');
    }

    function setText(id, value) {
        const el = document.getElementById(id);
        if (el) el.textContent = value;
    }

    function setHtml(id, value) {
        const el = document.getElementById(id);
        if (el) el.innerHTML = value;
    }

    function renderTrustContent(cfg) {
        const trust = cfg.checkout_trust || {};
        const branding = cfg.branding || {};
        const logo = branding.logo || '';
        const brandMark = document.getElementById('brand-mark');
        const logoEl = document.getElementById('brand-logo');
        if (brandMark && logoEl && (/^https?:\/\//i.test(logo) || /^\/static\//i.test(logo) || /^data:image\/(?:png|jpeg|webp|gif);base64,/i.test(logo))) {
            logoEl.src = logo;
            logoEl.alt = (branding.store_name || cfg.branch_name || 'Store') + ' logo';
            logoEl.onerror = () => {
                logoEl.removeAttribute('src');
                brandMark.style.display = 'none';
                const mainCol = document.getElementById('main-col');
                if (mainCol) mainCol.classList.remove('checkout-has-logo');
            };
            brandMark.style.display = 'flex';
            const mainCol = document.getElementById('main-col');
            if (mainCol) mainCol.classList.add('checkout-has-logo');
        }
        const methods = Array.isArray(trust.payment_methods) && trust.payment_methods.length
            ? trust.payment_methods
            : ['visa', 'mastercard', 'jcb', 'amex', 'diners', 'discover', 'unionpay', 'mir', '3ds'];
        const methodIcons = methods.map(paymentIcon).join('');
        setHtml('payment-badges', methodIcons);
        setHtml('mobile-payment-badges', methodIcons);
        const security = Array.isArray(trust.security_points) && trust.security_points.length
            ? trust.security_points.slice(0, 3)
            : ['SSL secured', '3DS ready', 'Private data'];
        setHtml('mobile-trust-points', security.map(item => `<span>${escapeHtml(item)}</span>`).join(''));
        const points = Array.isArray(trust.policy_points) && trust.policy_points.length
            ? trust.policy_points
            : ['Secure encrypted payment', 'Support is available if your order needs help', 'Returns and exchanges follow the store policy'];
        setHtml('policy-card', '<strong>Buyer protection</strong>' + points.map(item => `<div>${escapeHtml(item)}</div>`).join(''));
        const apply = document.getElementById('discount-apply');
        const note = document.getElementById('discount-note');
        const input = document.getElementById('discount-code');
        if (input && cfg.cart && cfg.cart.discount_code) {
            input.value = cfg.cart.discount_code;
        }
        if (apply && note && input) {
            apply.onclick = async () => {
                const code = input.value.trim();
                if (!code) {
                    note.textContent = 'Enter a discount code first.';
                    return;
                }
                if (!currentSessionId) {
                    note.textContent = 'Please refresh checkout from the store cart before applying a discount code.';
                    return;
                }
                await applyCheckoutDiscount(code, { note, button: apply, success: 'Discount applied successfully.' });
            };
        }
    }

    async function applyCheckoutDiscount(code, options) {
        const opts = options || {};
        if (!currentSessionId) throw new Error('Please refresh checkout from the store cart before applying a discount code.');
        if (opts.button) opts.button.disabled = true;
        if (opts.note) opts.note.textContent = 'Checking discount code...';
        try {
            const response = await fetch('/api/v1/checkout/discount', {
                method: 'POST',
                headers: { 'Content-Type': 'application/json', 'Accept': 'application/json' },
                body: JSON.stringify({ session_id: currentSessionId, code })
            });
            const data = await response.json().catch(() => ({}));
            if (!response.ok) throw new Error(data.error || 'Discount code could not be applied.');
            currentConfig = data;
            const input = document.getElementById('discount-code');
            if (input) input.value = (data.cart && data.cart.discount_code) || String(code || '').toUpperCase();
            updateOrderSummaryFromItems(data, ((data.cart && data.cart.items) || []).map(normalizeItem), data.cart || {});
            if (opts.note) opts.note.textContent = opts.success || 'Discount applied successfully.';
            return data;
        } catch (e) {
            if (opts.note) opts.note.textContent = e.message || 'Discount code could not be applied.';
            throw e;
        } finally {
            if (opts.button) opts.button.disabled = false;
        }
    }

    function paymentIcon(method) {
        const key = String(method || '').toLowerCase().replace(/[\s_-]+/g, '');
        const title = escapeHtml(String(method || '').trim() || 'Payment');
        if (key.includes('visa')) {
            return `<span class="pay-icon" title="${title}" aria-label="${title}"><span class="pay-text pay-visa">VISA</span></span>`;
        }
        if (key.includes('master')) {
            return `<span class="pay-icon" title="${title}" aria-label="${title}"><svg viewBox="0 0 48 30" role="img"><circle cx="20" cy="15" r="9" fill="#eb001b"/><circle cx="28" cy="15" r="9" fill="#f79e1b" fill-opacity=".92"/></svg></span>`;
        }
        if (key.includes('jcb')) {
            return `<span class="pay-icon" title="${title}" aria-label="${title}"><span class="pay-jcb"><span>J</span><span>C</span><span>B</span></span></span>`;
        }
        if (key.includes('amex') || key.includes('americanexpress')) {
            return `<span class="pay-icon" title="${title}" aria-label="${title}"><span class="pay-text pay-amex">AMEX</span></span>`;
        }
        if (key.includes('diners')) {
            return `<span class="pay-icon" title="${title}" aria-label="${title}"><svg viewBox="0 0 48 30" role="img"><rect x="10" y="7" width="28" height="16" rx="8" fill="#fff" stroke="#1b75bb" stroke-width="2"/><circle cx="20" cy="15" r="5" fill="#1b75bb"/><path d="M20 10a5 5 0 0 1 0 10" fill="#fff"/></svg></span>`;
        }
        if (key.includes('discover')) {
            return `<span class="pay-icon pay-discover" title="${title}" aria-label="${title}"><span>DISCOVER</span></span>`;
        }
        if (key.includes('union')) {
            return `<span class="pay-icon" title="${title}" aria-label="${title}"><span class="pay-unionpay">UnionPay</span></span>`;
        }
        if (key.includes('mir')) {
            return `<span class="pay-icon" title="${title}" aria-label="${title}"><span class="pay-text pay-mir">MIR</span></span>`;
        }
        if (key.includes('3ds') || key.includes('secure')) {
            return `<span class="pay-icon" title="${title}" aria-label="${title}"><span class="pay-3ds">3DS</span></span>`;
        }
        return `<span class="pay-icon" title="${title}" aria-label="${title}"><span class="pay-text">${escapeHtml(method)}</span></span>`;
    }

    function startCountdown(cfg) {
        const box = document.getElementById('checkout-countdown');
        const out = document.getElementById('countdown-time');
        if (!box || !out) return;
        const minutes = Math.max(1, parseInt((cfg.checkout_trust && cfg.checkout_trust.countdown_minutes) || 10, 10) || 10);
        const key = 'zf_checkout_deadline_' + (currentSessionId || activeBranchSlug || 'preview');
        const configuredDeadline = Date.now() + minutes * 60 * 1000;
        const parsedServerDeadline = cfg && cfg.expires_at ? Date.parse(cfg.expires_at) : 0;
        const serverDeadline = Number.isFinite(parsedServerDeadline) ? parsedServerDeadline : 0;
        let deadline = serverDeadline ? Math.min(serverDeadline, configuredDeadline) : parseInt(sessionStorage.getItem(key) || '0', 10);
        if (!serverDeadline && (!deadline || deadline < Date.now())) {
            deadline = configuredDeadline;
            try { sessionStorage.setItem(key, String(deadline)); } catch (_) {}
        }
        box.style.display = 'flex';
        const tick = () => {
            const remaining = Math.max(0, deadline - Date.now());
            const totalSeconds = Math.ceil(remaining / 1000);
            const mm = String(Math.floor(totalSeconds / 60)).padStart(2, '0');
            const ss = String(totalSeconds % 60).padStart(2, '0');
            out.textContent = mm + ':' + ss;
            if (remaining <= 0) {
                checkoutExpired = true;
                box.querySelector('span').textContent = 'Cart reservation expired. Please refresh totals before payment.';
                applyCheckoutExpiredState();
                showInlineResult('error', 'This checkout session has expired. Please return to the store and start checkout again.', { toast: false });
                return;
            }
            setTimeout(tick, 1000);
        };
        tick();
    }

    function applyCheckoutExpiredState() {
        if (!checkoutExpired) return;
        document.querySelectorAll('.checkout-pay-btn').forEach(btn => {
            btn.disabled = true;
            btn.textContent = 'Checkout expired';
        });
    }

    let exitOfferInstalled = false;
    let exitOfferBackRequested = false;

    function installExitOffer(cfg) {
        if (exitOfferInstalled) return;
        if (cfg && cfg.return_url) return;
        const offer = cfg && cfg.exit_offer;
        if (!offer || !offer.enabled || !offer.code || !currentSessionId) return;
        exitOfferInstalled = true;
        const key = 'zf_exit_offer_seen_' + currentSessionId;
        const forceTest = (() => {
            try {
                return new URLSearchParams(window.location.search).get('exit_offer_test') === '1';
            } catch (_) {
                return false;
            }
        })();
        const hasSeen = () => {
            try { return sessionStorage.getItem(key) === '1'; } catch (_) { return false; }
        };
        const markSeen = () => {
            try { sessionStorage.setItem(key, '1'); } catch (_) {}
        };
        const show = (source) => {
            if (hasSeen()) return;
            markSeen();
            exitOfferBackRequested = source === 'back';
            showExitOfferModal(offer);
        };
        if (forceTest) {
            try { sessionStorage.removeItem(key); } catch (_) {}
            setTimeout(() => show('test'), 700);
        }
        const maybeShowOnTopExit = event => {
            if (event.clientY <= 8) show('mouse');
        };
        document.addEventListener('mouseleave', maybeShowOnTopExit);
        document.addEventListener('mouseout', event => {
            if (!event.relatedTarget && !event.toElement) maybeShowOnTopExit(event);
        });
        try {
            history.pushState({ zfExitOffer: true }, '', window.location.href);
            window.addEventListener('popstate', () => {
                if (!hasSeen()) {
                    show('back');
                    history.pushState({ zfExitOffer: true }, '', window.location.href);
                }
            });
        } catch (_) {}
    }

    function showExitOfferModal(offer) {
        const modal = document.getElementById('exit-offer-modal');
        if (!modal) return;
        const poster = document.getElementById('exit-offer-poster');
        if (poster) {
            const imageUrl = String(offer.image_url || '').trim();
            if (/^https?:\/\//i.test(imageUrl)) {
                poster.src = imageUrl;
                poster.alt = offer.title || 'Checkout offer';
                poster.classList.add('show');
            } else {
                poster.removeAttribute('src');
                poster.classList.remove('show');
            }
        }
        setText('exit-offer-kicker', offer.kicker || 'Limited checkout offer');
        setText('exit-offer-title', offer.title || 'Wait, take an extra offer');
        setText('exit-offer-message', offer.message || 'Apply this limited checkout offer before you leave.');
        setText('exit-offer-code', offer.code || '');
        modal.classList.add('open');
        modal.setAttribute('aria-hidden', 'false');
        const apply = document.getElementById('exit-offer-apply');
        const close = document.getElementById('exit-offer-close');
        const applyLabel = offer.apply_text || 'Apply offer';
        const declineLabel = offer.decline_text || 'No thanks';
        if (apply) apply.textContent = applyLabel;
        if (close) close.textContent = declineLabel;
        if (apply) {
            apply.onclick = async () => {
                apply.textContent = 'Applying...';
                try {
                    await applyCheckoutDiscount(offer.code, { button: apply });
                    apply.textContent = 'Offer applied';
                    closeExitOffer(false);
                    showInlineResult('success', 'Your checkout offer has been applied.');
                } catch (e) {
                    apply.textContent = e.message || 'Offer unavailable';
                    setTimeout(() => { apply.textContent = applyLabel; }, 1800);
                }
            };
        }
        if (close) {
            close.onclick = () => closeExitOffer(exitOfferBackRequested);
        }
        modal.onclick = event => {
            if (event.target === modal) closeExitOffer(false);
        };
    }

    function closeExitOffer(continueLeaving) {
        const modal = document.getElementById('exit-offer-modal');
        if (modal) {
            modal.classList.remove('open');
            modal.setAttribute('aria-hidden', 'true');
        }
        if (continueLeaving) {
            exitOfferBackRequested = false;
            const target = safeNavigationUrl(document.referrer) || (activeBranchSlug ? '/b/' + encodeURIComponent(activeBranchSlug) + '/' : '/');
            setTimeout(() => window.location.assign(target), 0);
        }
    }

    function updateOrderSummaryFromItems(cfg, items, totals) {
        const ship = cfg.shipping || {};
        const subtotal = totals && Number.isFinite(Number(totals.subtotal_cents))
            ? Number(totals.subtotal_cents)
            : items.reduce((sum, item) => sum + item.price_cents * item.qty, 0);
        const originalSubtotal = totals && Number.isFinite(Number(totals.original_subtotal_cents))
            ? Number(totals.original_subtotal_cents)
            : items.reduce((sum, item) => sum + (item.original_line_cents || item.line_cents || item.price_cents * item.qty), 0);
        const discount = totals && Number.isFinite(Number(totals.total_discount_cents))
            ? Number(totals.total_discount_cents)
            : Math.max(0, originalSubtotal - subtotal);
        const shipping = totals && Number.isFinite(Number(totals.shipping_cents))
            ? Number(totals.shipping_cents)
            : (parseInt(ship.amount_cents || 0, 10) || 0);
        const fee = totals && Number.isFinite(Number(totals.fee_amount_cents))
            ? Number(totals.fee_amount_cents)
            : 0;
        const baseTotal = totals && Number.isFinite(Number(totals.total_cents))
            ? Number(totals.total_cents)
            : subtotal + shipping;
        const chargeTotal = totals && Number.isFinite(Number(totals.charge_total_cents))
            ? Number(totals.charge_total_cents)
            : baseTotal + fee;
        const displaySubtotal = Math.max(0, baseTotal - shipping);
        const total = items.length ? baseTotal : null;
        const quantityCount = items.reduce((sum, item) => sum + item.qty, 0);
        const currency = (totals && totals.currency) || currentCurrency || 'USD';
        const itemHtml = renderCartItems(items, currency);

        setHtml('cart-lines', itemHtml);
        setHtml('mobile-cart-lines', itemHtml);
        setText('summary-count', String(quantityCount));
        setText('mobile-summary-count', quantityCount === 1 ? '1 item' : quantityCount + ' items');
        setText('sum-sub', items.length ? money(displaySubtotal, currency) : '-');
        setText('mobile-sum-sub', items.length ? money(displaySubtotal, currency) : '-');
        setText('sum-original', items.length && discount > 0 ? money(originalSubtotal, currency) : '-');
        setText('mobile-sum-original', items.length && discount > 0 ? money(originalSubtotal, currency) : '-');
        setText('sum-discount', items.length && discount > 0 ? '-' + money(discount, currency) : '-');
        setText('mobile-sum-discount', items.length && discount > 0 ? '-' + money(discount, currency) : '-');
        ['sum-original-row', 'sum-discount-row', 'mobile-sum-original-row', 'mobile-sum-discount-row'].forEach(id => {
            const el = document.getElementById(id);
            if (el) el.style.display = items.length && discount > 0 ? 'flex' : 'none';
        });
        const shippingLabel = (totals && totals.shipping_label) || ship.label || 'Shipping';
        const shippingText = items.length && shipping === 0 ? 'Free' : money(shipping, currency);
        const freeHint = freeShippingHint(ship, subtotal, shipping, currency);
        setText('sum-ship-label', shippingLabel);
        setText('mobile-sum-ship-label', shippingLabel);
        setText('sum-ship', shippingText);
        setText('mobile-sum-ship', shippingText);
        setHtml('shipping-free-hint', freeHint);
        setHtml('mobile-shipping-free-hint', freeHint);
        setText('sum-total', total == null ? '-' : money(total, currency));
        setText('mobile-sum-total', total == null ? '-' : money(total, currency));
        setText('mobile-summary-total', total == null ? '-' : money(total, currency));
        currentItems = items;
        currentTotals = total == null ? null : {
            subtotal_cents: subtotal,
            original_subtotal_cents: originalSubtotal,
            total_discount_cents: discount,
            shipping_cents: shipping,
            fee_amount_cents: fee,
            total_cents: baseTotal,
            charge_total_cents: chargeTotal
        };
        currentCurrency = currency;

        const mobileSummary = document.getElementById('mobile-summary');
        const mobileToggle = document.getElementById('mobile-summary-toggle');
        if (mobileSummary && mobileToggle && !mobileSummary.dataset.summaryReady) {
            mobileSummary.dataset.summaryReady = '1';
            const checkoutUi = (cfg && cfg.checkout_ui) || {};
            if (checkoutUi.mobile_summary_default_open) mobileSummary.classList.add('open');
            else mobileSummary.classList.remove('open');
            mobileToggle.onclick = () => {
                mobileSummary.dataset.userToggled = '1';
                mobileSummary.classList.toggle('open');
            };
        }
    }

    function freeShippingHint(ship, subtotal, shipping, currency) {
        if (!shipping || !Array.isArray(ship.rules)) return '';
        const freeRule = ship.rules
            .filter(rule => Number(rule && rule.shipping_cents) === 0 && Number(rule && rule.min_subtotal_cents) > subtotal)
            .sort((a, b) => Number(a.min_subtotal_cents || 0) - Number(b.min_subtotal_cents || 0))[0];
        if (!freeRule) return '';
        const remaining = Math.max(0, Number(freeRule.min_subtotal_cents || 0) - subtotal);
        const template = String(ship.free_hint || 'Add {amount} more for free shipping');
        const text = template.replace('{amount}', money(remaining, currency || 'USD'));
        return `<div class="free-shipping-hint">${escapeHtml(text)}</div>`;
    }

    async function updateOrderSummary(cfg) {
        if (cfg.cart && Array.isArray(cfg.cart.items)) {
            updateOrderSummaryFromItems(cfg, cfg.cart.items.map(normalizeItem), cfg.cart);
            return;
        }
        const requestItems = checkoutRequestItems();
        if (requestItems.length) {
            try {
                const response = await fetch('/api/v1/checkout/cart', {
                    method: 'POST',
                    headers: { 'Content-Type': 'application/json' },
                    body: JSON.stringify({ branch: activeBranchSlug, items: requestItems })
                });
                const data = await response.json();
                if (!response.ok) throw new Error(data.error || 'cart verification failed');
                updateOrderSummaryFromItems(cfg, (data.items || []).map(normalizeItem), data);
                return;
            } catch (e) {
                console.warn('Shoplazza cart verification failed:', e.message);
            }
        }
        updateOrderSummaryFromItems(cfg, parseCartItems(), null);
    }

    function shippingChoice(cfg) {
        const ship = cfg.shipping || {};
        const amount = Number(ship.amount_cents || 0);
        const currency = (cfg.cart && cfg.cart.currency) || currentCurrency || 'USD';
        return `
            <div class="shipping-choice">
                <div>
                    <strong>${escapeHtml(ship.label || 'Standard Shipping')}</strong>
                    <div class="muted">${escapeHtml(ship.note || 'Tracked delivery after payment confirmation')}</div>
                </div>
                <strong>${amount === 0 ? 'Free' : money(amount, currency)}</strong>
            </div>`;
    }

    function paymentShell() {
        return `
            <div class="payment-shell">
                <div class="payment-secure-note">Secure encrypted card payment · 3DS bank verification supported</div>
                <label>Card number</label>
                <input type="text" id="card" inputmode="numeric" autocomplete="cc-number" placeholder="1234 1234 1234 1234">
                <div class="field-grid">
                    <div>
                        <label>Expiry</label>
                        <input type="text" id="exp" inputmode="numeric" autocomplete="cc-exp" placeholder="MM / YY">
                    </div>
                    <div>
                        <label>Security code</label>
                        <input type="text" id="cvv" inputmode="numeric" autocomplete="cc-csc" placeholder="CVC">
                    </div>
                </div>
            </div>`;
    }

    const countryOptions = [
        ['US', 'United States'], ['CA', 'Canada'], ['GB', 'United Kingdom'], ['AU', 'Australia'],
        ['NZ', 'New Zealand'], ['IE', 'Ireland'], ['DE', 'Germany'], ['FR', 'France'],
        ['IT', 'Italy'], ['ES', 'Spain'], ['NL', 'Netherlands'], ['BE', 'Belgium'],
        ['SE', 'Sweden'], ['NO', 'Norway'], ['DK', 'Denmark'], ['FI', 'Finland'],
        ['CH', 'Switzerland'], ['AT', 'Austria'], ['PT', 'Portugal'], ['PL', 'Poland'],
        ['CZ', 'Czechia'], ['HU', 'Hungary'], ['RO', 'Romania'], ['GR', 'Greece'],
        ['LU', 'Luxembourg'], ['IS', 'Iceland'], ['JP', 'Japan'], ['KR', 'South Korea'],
        ['SG', 'Singapore'], ['HK', 'Hong Kong SAR'], ['TW', 'Taiwan'], ['MY', 'Malaysia'],
        ['TH', 'Thailand'], ['PH', 'Philippines'], ['VN', 'Vietnam'], ['ID', 'Indonesia'],
        ['IN', 'India'], ['AE', 'United Arab Emirates'], ['SA', 'Saudi Arabia'], ['IL', 'Israel'],
        ['TR', 'Turkey'], ['ZA', 'South Africa'], ['MX', 'Mexico'], ['BR', 'Brazil'],
        ['CL', 'Chile'], ['CO', 'Colombia'], ['AR', 'Argentina']
    ];

    function countryByCode(code) {
        const normalized = String(code || '').trim().toUpperCase();
        return countryOptions.find(([itemCode]) => itemCode === normalized) || null;
    }

    function countryExactByInput(value) {
        const text = String(value || '').trim().toLowerCase();
        if (!text) return null;
        return countryOptions.find(([code, name]) => (
            code.toLowerCase() === text ||
            name.toLowerCase() === text
        )) || null;
    }

    function countryByInput(value) {
        const text = String(value || '').trim().toLowerCase();
        if (!text) return null;
        return countryExactByInput(value) || countryOptions.find(([, name]) => name.toLowerCase().startsWith(text)) || null;
    }

    function countryMatches(value) {
        const text = String(value || '').trim().toLowerCase();
        const priority = new Set(['US', 'CA', 'GB', 'AU', 'DE', 'FR']);
        if (!text) {
            return [
                ...countryOptions.filter(([code]) => priority.has(code)),
                ...countryOptions.filter(([code]) => !priority.has(code))
            ];
        }
        return countryOptions.filter(([code, name]) => (
            code.toLowerCase().includes(text) ||
            name.toLowerCase().includes(text)
        ));
    }

    function addressFields() {
        return `
            <div class="field-grid">
                <div class="full">
                    <label>Email</label>
                    <input type="email" id="email" autocomplete="email" placeholder="you@example.com" required>
                </div>
                <div class="full">
                    <label>Full name</label>
                    <input type="text" id="name" autocomplete="name" placeholder="Name on delivery" required>
                </div>
                <div class="full">
                    <label>Address</label>
                    <input type="text" id="address" autocomplete="street-address" placeholder="Street address" required>
                </div>
                <div>
                    <label>City</label>
                    <input type="text" id="city" autocomplete="address-level2" required>
                </div>
                <div>
                    <label id="province-label">State / Province</label>
                    <input type="text" id="province" autocomplete="address-level1" required>
                </div>
                <div>
                    <label>Phone</label>
                    <input type="tel" id="phone" autocomplete="tel" placeholder="+1 555 555 0100" required>
                </div>
                <div>
                    <label id="zip-label">ZIP / Postal code</label>
                    <input type="text" id="zip" autocomplete="postal-code" required>
                </div>
                <div class="country-picker">
                    <label>Country / Region</label>
                    <input type="text" id="country-name" autocomplete="country-name" placeholder="Search or select country" required>
                    <input type="hidden" id="country" value="US">
                    <div class="country-menu" id="country-menu" role="listbox"></div>
                </div>
            </div>`;
    }

    function escapeHtml(value) {
        return String(value || '').replace(/[&<>"']/g, (ch) => ({
            '&': '&amp;',
            '<': '&lt;',
            '>': '&gt;',
            '"': '&quot;',
            "'": '&#39;'
        }[ch]));
    }

    function digits(value) {
        return String(value || '').replace(/\D/g, '');
    }

    function cardNumberValidation(value) {
        const d = digits(value);
        if (!d) return { ok: false, reason: 'missing' };
        if (d.length < 13 || d.length > 19) return { ok: false, reason: 'length' };
        let sum = 0;
        let doubleDigit = false;
        for (let i = d.length - 1; i >= 0; i -= 1) {
            let n = parseInt(d.charAt(i), 10);
            if (doubleDigit) {
                n *= 2;
                if (n > 9) n -= 9;
            }
            sum += n;
            doubleDigit = !doubleDigit;
        }
        return { ok: sum > 0 && sum % 10 === 0, reason: sum % 10 === 0 ? '' : 'checksum' };
    }

    function fieldValue(id) {
        const el = document.getElementById(id);
        return el ? el.value.trim() : '';
    }

    function scrollToCheckoutTarget(target) {
        if (!target) return;
        setTimeout(() => {
            try {
                const rect = target.getBoundingClientRect();
                const absoluteTop = rect.top + window.pageYOffset;
                const offset = Math.max(24, Math.min(90, Math.round(window.innerHeight * 0.12)));
                window.scrollTo({ top: Math.max(0, absoluteTop - offset), behavior: 'smooth' });
            } catch (_) {
                try { target.scrollIntoView({ behavior: 'smooth', block: 'center' }); } catch (__) {}
            }
        }, 30);
    }

    function showCheckoutToast(type, message) {
        try {
            let toast = document.getElementById('checkout-toast');
            if (!toast) {
                toast = document.createElement('div');
                toast.id = 'checkout-toast';
                toast.style.cssText = 'position:fixed;left:16px;right:16px;bottom:max(16px,env(safe-area-inset-bottom));z-index:9999;max-width:440px;margin:0 auto;padding:12px 14px;border-radius:14px;font-size:13px;font-weight:700;line-height:1.35;box-shadow:0 14px 34px rgba(15,23,42,.22);transform:translateY(26px);opacity:0;pointer-events:none;transition:opacity .2s ease,transform .2s ease;background:#111827;color:#fff;';
                document.body.appendChild(toast);
            }
            toast.textContent = message;
            toast.style.background = type === 'pending' ? '#3b2f14' : type === 'success' ? '#0f5132' : '#111827';
            requestAnimationFrame(() => {
                toast.style.opacity = '1';
                toast.style.transform = 'translateY(0)';
            });
            clearTimeout(showCheckoutToast.timer);
            showCheckoutToast.timer = setTimeout(() => {
                try {
                    toast.style.opacity = '0';
                    toast.style.transform = 'translateY(26px)';
                } catch (_) {}
            }, type === 'pending' ? 5000 : 4200);
        } catch (_) {}
    }

    function clearFieldErrors() {
        ['email', 'name', 'phone', 'address', 'city', 'province', 'zip', 'country-name', 'card', 'exp', 'cvv'].forEach(id => {
            const el = document.getElementById(id);
            if (!el) return;
            el.style.borderColor = '';
            el.style.boxShadow = '';
            el.removeAttribute('aria-invalid');
        });
    }

    function highlightField(id) {
        const el = document.getElementById(id);
        if (!el) return null;
        el.setAttribute('aria-invalid', 'true');
        el.style.borderColor = '#e5484d';
        el.style.boxShadow = '0 0 0 3px rgba(229,72,77,.16)';
        return el;
    }

    function showValidationError(message, fieldIds) {
        clearFieldErrors();
        const ids = Array.isArray(fieldIds) ? fieldIds : [];
        const first = ids.map(highlightField).find(Boolean);
        showInlineResult('error', message, { target: first || null });
        if (first) {
            setTimeout(() => {
                try { first.focus({ preventScroll: true }); } catch (_) { try { first.focus(); } catch (__) {} }
            }, 220);
        }
    }

    function selectedCountryCode() {
        const visibleText = fieldValue('country-name');
        const exact = countryExactByInput(visibleText);
        if (visibleText && !exact) return '';
        const code = exact ? exact[0] : fieldValue('country');
        return countryByCode(code) ? code : '';
    }

    function provinceRequiredForCountry(code) {
        return ['US', 'CA', 'AU', 'BR', 'MX', 'JP'].includes(String(code || '').toUpperCase());
    }

    const dialCodeByCountry = {
        US: '1', CA: '1', GB: '44', AU: '61', NZ: '64', IE: '353',
        DE: '49', FR: '33', IT: '39', ES: '34', NL: '31', BE: '32',
        CH: '41', AT: '43', DK: '45', SE: '46', NO: '47', FI: '358',
        PL: '48', CZ: '420', PT: '351', GR: '30', HK: '852', SG: '65',
        JP: '81', KR: '82', MY: '60', TH: '66', PH: '63', ID: '62',
        VN: '84', IN: '91', AE: '971', SA: '966', IL: '972', ZA: '27',
        BR: '55', MX: '52', CL: '56', CO: '57', AR: '54'
    };

    function formatPostalCodeForCountry(code, value) {
        const raw = String(value || '').trim();
        if (!raw) return '';
        const country = String(code || '').toUpperCase();
        if (country === 'US') {
            const digits = raw.replace(/\D/g, '').slice(0, 9);
            return digits.length > 5 ? digits.slice(0, 5) + '-' + digits.slice(5) : digits;
        }
        if (country === 'CA') {
            const compact = raw.toUpperCase().replace(/[^A-Z0-9]/g, '').slice(0, 6);
            return compact.length > 3 ? compact.slice(0, 3) + ' ' + compact.slice(3) : compact;
        }
        if (country === 'GB') {
            const compact = raw.toUpperCase().replace(/[^A-Z0-9]/g, '').slice(0, 8);
            return compact.length > 3 ? compact.slice(0, -3) + ' ' + compact.slice(-3) : compact;
        }
        if (['AU', 'NZ', 'SG', 'CH', 'AT', 'DK', 'SE', 'NO', 'FI'].includes(country)) {
            return raw.replace(/\D/g, '').slice(0, country === 'SG' ? 6 : 5);
        }
        return raw.toUpperCase().replace(/\s+/g, ' ');
    }

    function normalizePhoneForCountry(code, value) {
        const raw = String(value || '').trim();
        if (!raw) return '';
        if (raw.charAt(0) === '+') return '+' + raw.slice(1).replace(/[^\d]/g, '');
        const dial = dialCodeByCountry[String(code || '').toUpperCase()] || '';
        if (!dial) return raw;
        let digits = raw.replace(/\D/g, '');
        if (!digits) return raw;
        if (digits.indexOf('00') === 0) digits = digits.slice(2);
        if (digits.indexOf(dial) === 0 && digits.length > dial.length + 5) return '+' + digits;
        if (digits.charAt(0) === '0' && dial !== '1') digits = digits.slice(1);
        return '+' + dial + digits;
    }

    function updatePhonePlaceholder(code) {
        const phone = document.getElementById('phone');
        if (!phone) return;
        const dial = dialCodeByCountry[String(code || '').toUpperCase()] || '1';
        phone.placeholder = '+' + dial + ' phone number';
    }

    function installAddressAssist() {
        const phone = document.getElementById('phone');
        const zip = document.getElementById('zip');
        const country = () => selectedCountryCode() || fieldValue('country') || 'US';
        if (phone && !phone.dataset.phoneAssistReady) {
            phone.dataset.phoneAssistReady = '1';
            phone.addEventListener('blur', () => {
                const next = normalizePhoneForCountry(country(), phone.value);
                if (next) phone.value = next;
            });
        }
        if (zip && !zip.dataset.postalAssistReady) {
            zip.dataset.postalAssistReady = '1';
            zip.addEventListener('blur', () => {
                const next = formatPostalCodeForCountry(country(), zip.value);
                if (next) zip.value = next;
            });
            zip.addEventListener('input', () => {
                zip.value = zip.value.replace(/[^\w\s-]/g, '').toUpperCase();
            });
        }
        updatePhonePlaceholder(country());
    }

    function setFieldValue(id, value) {
        const el = document.getElementById(id);
        if (el && value && !el.value) el.value = String(value);
    }

    function prefillCheckoutCustomer(cfg) {
        const snapshot = (cfg && cfg.customer) || {};
        const customer = snapshot.customer || {};
        const address = snapshot.shipping_address || {};
        const fullName = customer.full_name || [customer.first_name, customer.last_name].filter(Boolean).join(' ');
        setFieldValue('name', fullName);
        setFieldValue('email', customer.email);
        setFieldValue('phone', customer.phone);
        setFieldValue('address', address.address1);
        setFieldValue('city', address.city);
        setFieldValue('province', address.state || address.province);
        const snapshotCountry = countryByCode(address.country_code || address.country) || countryByInput(address.country || address.country_code);
        if (snapshotCountry) applyCountrySelection(snapshotCountry, { persist: false });
        setFieldValue('zip', address.zip_code || address.zip);
    }

    function splitName(fullName) {
        const parts = fullName.trim().split(/\s+/).filter(Boolean);
        return {
            first_name: parts[0] || '',
            last_name: parts.slice(1).join(' ') || '',
            full_name: fullName.trim()
        };
    }

    function checkoutCustomerSnapshot() {
        const holder = splitName(fieldValue('name'));
        return {
            customer: {
                first_name: holder.first_name,
                last_name: holder.last_name,
                full_name: holder.full_name,
                email: fieldValue('email'),
                phone: fieldValue('phone')
            },
            shipping_address: {
                address1: fieldValue('address'),
                city: fieldValue('city'),
                state: fieldValue('province'),
                country: selectedCountryCode() || fieldValue('country') || 'US',
                zip_code: fieldValue('zip')
            }
        };
    }

    function customerReadyForPending(snapshot) {
        const c = snapshot.customer || {};
        const a = snapshot.shipping_address || {};
        return !!(currentSessionId && c.email && c.full_name && a.address1 && a.city && a.zip_code);
    }

    async function saveCheckoutCustomer(options) {
        options = options || {};
        const snapshot = checkoutCustomerSnapshot();
        if (!customerReadyForPending(snapshot)) return null;
        const signature = JSON.stringify(snapshot);
        if (!options.force && signature === pendingCustomerSignature) return null;
        pendingCustomerSignature = signature;
        try {
            const response = await fetchWithTimeout('/api/v1/checkout/session/' + encodeURIComponent(currentSessionId) + '/customer', {
                method: 'POST',
                headers: { 'Content-Type': 'application/json', 'Accept': 'application/json' },
                body: signature
            }, 12000);
            const data = await response.json().catch(() => ({}));
            if (!response.ok || data.error) {
                reportCheckoutEvent('checkout_customer_save_failed', data.error || response.status || 'unknown');
                return { ok: false, error: data.error || 'customer_save_failed' };
            }
            return Object.assign({ ok: true }, data);
        } catch (_) {
            reportCheckoutEvent('checkout_customer_save_failed', 'network');
            return null;
        }
    }

    function scheduleCheckoutCustomerSave() {
        if (pendingCustomerTimer) clearTimeout(pendingCustomerTimer);
        pendingCustomerTimer = setTimeout(() => {
            saveCheckoutCustomer();
        }, 900);
    }

    function expiryParts(value) {
        const d = digits(value);
        if (d.length < 4) return null;
        const month = d.slice(0, 2);
        const year = d.length >= 6 ? d.slice(-2) : d.slice(2, 4);
        const monthNum = parseInt(month, 10);
        if (monthNum < 1 || monthNum > 12) return null;
        const yearNum = 2000 + parseInt(year, 10);
        const now = new Date();
        const currentYear = now.getFullYear();
        const currentMonth = now.getMonth() + 1;
        if (yearNum < currentYear || (yearNum === currentYear && monthNum < currentMonth)) return null;
        if (yearNum > currentYear + 25) return null;
        return { month, year };
    }

    function formatExpiryValue(value) {
        let d = digits(value).slice(0, 6);
        if (d.length === 1 && parseInt(d, 10) > 1) d = '0' + d;
        if (d.length >= 2) {
            let month = d.slice(0, 2);
            const rest = d.slice(2);
            return rest ? month + ' / ' + (rest.length > 2 ? rest.slice(-2) : rest) : month;
        }
        return d;
    }

    function formatCardNumberValue(value) {
        const d = digits(value).slice(0, 19);
        const groups = /^3[47]/.test(d) ? [4, 6, 5] : [4, 4, 4, 4, 3];
        const parts = [];
        let pos = 0;
        groups.forEach(size => {
            const part = d.slice(pos, pos + size);
            if (part) parts.push(part);
            pos += size;
        });
        return parts.join(' ');
    }

    function installPaymentInputFormatting() {
        const card = document.getElementById('card');
        if (card && !card.dataset.formatted) {
            card.dataset.formatted = '1';
            card.maxLength = 23;
            card.addEventListener('input', () => {
                card.value = formatCardNumberValue(card.value);
            });
            card.addEventListener('blur', () => {
                card.value = formatCardNumberValue(card.value);
            });
        }
        const exp = document.getElementById('exp');
        if (exp && !exp.dataset.formatted) {
            exp.dataset.formatted = '1';
            exp.maxLength = 7;
            exp.addEventListener('input', () => {
                exp.value = formatExpiryValue(exp.value);
            });
            exp.addEventListener('blur', () => {
                exp.value = formatExpiryValue(exp.value);
            });
        }
        const cvv = document.getElementById('cvv');
        if (cvv && !cvv.dataset.formatted) {
            cvv.dataset.formatted = '1';
            cvv.maxLength = 4;
            cvv.addEventListener('input', () => {
                cvv.value = digits(cvv.value).slice(0, 4);
            });
        }
    }

    function installCountryDefault() {
        const hidden = document.getElementById('country');
        const visible = document.getElementById('country-name');
        const menu = document.getElementById('country-menu');
        if (!hidden || !visible || !menu || visible.dataset.countryPickerReady) return;
        visible.dataset.countryPickerReady = '1';
        const saved = countryByCode(localStorage.getItem('zf_checkout_country') || '');
        const locale = String((navigator.languages && navigator.languages[0]) || navigator.language || '').toUpperCase();
        const region = (locale.match(/[-_]([A-Z]{2})$/) || [])[1] || '';
        const detected = countryByCode(region);
        const selected = saved || detected || countryByCode('US');
        applyCountrySelection(selected);

        const openMenu = () => {
            renderCountryMenu(visible.value);
            menu.classList.add('open');
        };
        const closeMenu = () => {
            menu.classList.remove('open');
        };
        visible.addEventListener('input', () => {
            const exact = countryExactByInput(visible.value);
            if (exact) {
                const [code] = exact;
                hidden.value = code;
                updateAddressLabels(code);
                updatePhonePlaceholder(code);
            }
            renderCountryMenu(visible.value);
            menu.classList.add('open');
        });
        visible.addEventListener('focus', openMenu);
        visible.addEventListener('click', openMenu);
        visible.addEventListener('keydown', (event) => {
            if (event.key === 'Escape') closeMenu();
        });
        visible.addEventListener('change', () => {
            const match = countryByInput(visible.value) || selected;
            applyCountrySelection(match);
        });
        visible.addEventListener('blur', () => {
            setTimeout(() => {
                const match = countryByInput(visible.value) || countryByCode(hidden.value) || selected;
                applyCountrySelection(match);
                closeMenu();
            }, 120);
        });

        document.addEventListener('click', (event) => {
            if (!menu.contains(event.target) && event.target !== visible) closeMenu();
        });
    }

    function applyCountrySelection(country, options) {
        if (!country) return;
        const [code, name] = country;
        const hidden = document.getElementById('country');
        const visible = document.getElementById('country-name');
        if (hidden) hidden.value = code;
        if (visible) visible.value = name;
        updateAddressLabels(code);
        updatePhonePlaceholder(code);
        const zip = document.getElementById('zip');
        if (zip && zip.value) zip.value = formatPostalCodeForCountry(code, zip.value);
        if (!options || options.persist !== false) {
            try { localStorage.setItem('zf_checkout_country', code); } catch (_) {}
        }
    }

    function renderCountryMenu(query) {
        const menu = document.getElementById('country-menu');
        if (!menu) return;
        const matches = countryMatches(query).slice(0, 80);
        if (!matches.length) {
            menu.innerHTML = '<div class="country-empty">No country found</div>';
            return;
        }
        menu.innerHTML = matches.map(([code, name]) => (
            `<button type="button" class="country-option" data-code="${code}" role="option">` +
            `<span>${escapeHtml(name)}</span><code>${code}</code></button>`
        )).join('');
        menu.querySelectorAll('.country-option').forEach(button => {
            button.addEventListener('mousedown', event => {
                event.preventDefault();
                const selected = countryByCode(button.dataset.code);
                applyCountrySelection(selected);
                menu.classList.remove('open');
            });
        });
    }

    function updateAddressLabels(code) {
        const province = document.getElementById('province-label');
        const zip = document.getElementById('zip-label');
        const labels = {
            US: ['State', 'ZIP code'],
            CA: ['Province', 'Postal code'],
            GB: ['County / Region', 'Postcode'],
            AU: ['State / Territory', 'Postcode'],
            NZ: ['Region', 'Postcode'],
            IE: ['County', 'Eircode'],
            HK: ['District', 'Postal code'],
            SG: ['Area', 'Postal code'],
            JP: ['Prefecture', 'Postal code']
        };
        const [provinceText, zipText] = labels[code] || ['State / Province', 'ZIP / Postal code'];
        if (province) province.textContent = provinceText;
        if (zip) zip.textContent = zipText;
    }

    function showInlineResult(type, message, options) {
        let box = document.getElementById('checkout-message');
        if (!box) {
            box = document.createElement('div');
            box.id = 'checkout-message';
            const root = document.getElementById('checkout-root');
            root.parentNode.insertBefore(box, root);
        }
        box.setAttribute('role', type === 'success' ? 'status' : 'alert');
        box.setAttribute('aria-live', 'polite');
        box.style.cssText = 'margin:18px 0;padding:14px 16px;border-radius:12px;font-size:14px;line-height:1.5;';
        if (type === 'success') {
            box.style.background = '#e9f8ef';
            box.style.color = '#0b6b3e';
            box.style.border = '1px solid #b9e5c8';
        } else if (type === 'pending') {
            box.style.background = '#fff8e1';
            box.style.color = '#7a4b00';
            box.style.border = '1px solid #f0d48a';
        } else {
            box.style.background = '#fff';
            box.style.color = '#8f1d1d';
            box.style.border = '1px solid #f1d4d1';
            box.style.boxShadow = '0 8px 22px rgba(127,29,29,.08)';
        }
        box.textContent = message;
        scrollToCheckoutTarget((options && options.target) || box);
        if (!options || options.toast !== false) {
            showCheckoutToast(type, message);
        }
    }

    function showVerificationFallback(url, orderId) {
        let box = document.getElementById('checkout-message');
        if (!box) {
            showInlineResult('pending', 'Opening bank verification...');
            box = document.getElementById('checkout-message');
        }
        if (!box) return;
        box.setAttribute('role', 'alert');
        box.setAttribute('aria-live', 'assertive');
        box.style.cssText = 'margin:18px 0;padding:14px 16px;border-radius:12px;font-size:14px;line-height:1.5;background:#fff8e1;color:#7a4b00;border:1px solid #f0d48a;';
        box.innerHTML = '<strong>Bank verification is opening...</strong><br>If it does not open automatically in this browser, tap the button below to continue verification.';
        const btn = document.createElement('button');
        btn.type = 'button';
        btn.textContent = 'Continue bank verification';
        btn.style.cssText = 'display:block;margin-top:12px;padding:11px 16px;border:0;border-radius:10px;background:#111827;color:#fff;font-weight:700;cursor:pointer;';
        btn.onclick = function () {
            reportCheckoutEvent('payment_3ds_manual_continue', orderId || 'manual');
            btn.disabled = true;
            btn.textContent = 'Opening...';
            try { window.location.assign(url); } catch (_) { window.location.href = url; }
            setTimeout(() => {
                btn.disabled = false;
                btn.textContent = 'Continue bank verification';
            }, 3500);
        };
        box.appendChild(btn);
        scrollToCheckoutTarget(box);
    }

    function redirectToPaymentVerification(url, orderId) {
        if (!url) return;
        const startedHref = window.location.href;
        let leavingPage = false;
        const markLeaving = () => { leavingPage = true; };
        try {
            window.addEventListener('pagehide', markLeaving, { once: true });
            document.addEventListener('visibilitychange', () => {
                if (document.visibilityState === 'hidden') markLeaving();
            }, { once: true });
        } catch (_) {}
        reportCheckoutEvent('payment_3ds_redirect', orderId || '');
        const navigate = () => {
            if (leavingPage) return;
            try { window.location.assign(url); } catch (_) { window.location.href = url; }
        };
        navigate();
        [220, 900, 3500].forEach(delay => {
            setTimeout(() => {
                try {
                    if (!leavingPage && document.visibilityState !== 'hidden' && window.location.href === startedHref) {
                        navigate();
                    }
                } catch (_) {}
            }, delay);
        });
        setTimeout(() => {
            try {
                if (!leavingPage && document.visibilityState !== 'hidden' && window.location.href === startedHref) {
                    reportCheckoutEvent('payment_3ds_redirect_stalled', orderId || '');
                    showVerificationFallback(url, orderId);
                }
            } catch (_) {}
        }, 8000);
    }

    function paymentVerifyBridgeUrl(orderId) {
        return '/payment-verify/' + encodeURIComponent(orderId || '') + '?bridge=1';
    }

    function customerConfirmationSnapshot(orderId) {
        const country = countryByCode(fieldValue('country'));
        const countryName = country ? country[1] : (fieldValue('country') || '');
        const addressParts = [
            fieldValue('address'),
            fieldValue('city'),
            fieldValue('province'),
            fieldValue('zip'),
            countryName
        ].filter(Boolean);
        return {
            orderId,
            name: fieldValue('name'),
            email: fieldValue('email'),
            phone: fieldValue('phone'),
            address: addressParts.join(', '),
            country: countryName,
            items: currentItems.slice(),
            totals: currentTotals ? Object.assign({}, currentTotals) : null,
            currency: currentCurrency || 'USD',
            returnUrl: (currentConfig && currentConfig.return_url) || ''
        };
    }

    function customerConfirmationSnapshotFromConfig(cfg, orderId) {
        const snapshot = (cfg && cfg.customer) || {};
        const customer = snapshot.customer || {};
        const address = snapshot.shipping_address || {};
        const fullName = customer.full_name || [customer.first_name, customer.last_name].filter(Boolean).join(' ');
        const country = countryByCode(address.country || '');
        const countryName = country ? country[1] : (address.country || '');
        const addressParts = [
            address.address1 || address.address || '',
            address.city || '',
            address.state || address.province || '',
            address.zip_code || address.zip || '',
            countryName
        ].filter(Boolean);
        return {
            orderId,
            name: fullName,
            email: customer.email || '',
            phone: customer.phone || '',
            address: addressParts.join(', '),
            country: countryName,
            items: currentItems.slice(),
            totals: currentTotals ? Object.assign({}, currentTotals) : null,
            currency: currentCurrency || (cfg && cfg.cart && cfg.cart.currency) || 'USD',
            returnUrl: (cfg && cfg.return_url) || ''
        };
    }

    async function restorePaymentReturnStatus(cfg) {
        const orderId = paymentReturnOrderId();
        if (!orderId) return false;
        const snapshot = customerConfirmationSnapshotFromConfig(cfg, orderId);
        try {
            const response = await fetchWithTimeout('/api/v1/payment/status/' + encodeURIComponent(orderId), {
                cache: 'no-store',
                credentials: 'same-origin'
            }, 15000);
            const data = await response.json().catch(() => ({}));
            if (!response.ok || !data || data.ok === false) {
                const err = new Error((data && data.error) || 'status failed');
                err.status = response.status;
                throw err;
            }
            const result = data && data.data && data.data.result ? data.data.result : {};
            const code = normalizePaymentCode(result.result_code || result.status);
            if (code === 'SUCCEEDED' || code === 'SUCCESS') {
                renderPaymentSuccessPage(snapshot, result);
                return true;
            }
            if (code === 'THREEDS_REQUIRED' && result.next_action && result.next_action.redirect_url) {
                checkoutPaymentInFlight = true;
                showInlineResult('pending', 'Bank verification still needs to be completed. Opening the secure verification page again.');
                redirectToPaymentVerification(ensureBridgeVerificationUrl(result.next_action.redirect_url, orderId), orderId);
                return false;
            }
            if (code === 'PENDING' || code === 'PROCESSING' || code === 'THREEDS_REQUIRED') {
                checkoutPaymentInFlight = true;
                renderCheckoutForm(cfg);
                await updateOrderSummary(cfg);
                const btn = document.querySelector('.checkout-pay-btn');
                if (btn) {
                    btn.disabled = true;
                    btn.textContent = 'Confirming payment...';
                }
                showInlineResult('pending', 'Your payment is still being confirmed. Please keep this page open and do not submit another payment.');
                pollCheckoutPaymentStatus(orderId, snapshot, btn, 'Pay securely');
                return false;
            }
            renderCheckoutForm(cfg);
            await updateOrderSummary(cfg);
            startCountdown(cfg);
            showValidationError(paymentDisplay(result).message || 'Payment was not completed. Please check your card details or try another card.', ['card']);
            return false;
        } catch (err) {
            if (err && err.status && err.status < 500) {
                renderCheckoutForm(cfg);
                await updateOrderSummary(cfg);
                startCountdown(cfg);
                showValidationError('We could not find this payment reference. Please check your details and try again, or return to the store to restart checkout.', []);
            } else {
                renderCheckoutForm(cfg);
                await updateOrderSummary(cfg);
                const btn = document.querySelector('.checkout-pay-btn');
                if (btn) {
                    btn.disabled = true;
                    btn.textContent = 'Confirming payment...';
                }
                checkoutPaymentInFlight = true;
                showInlineResult('pending', 'We are confirming your payment. Please keep this page open and do not submit another payment.');
                pollCheckoutPaymentStatus(orderId, snapshot, btn, 'Pay securely');
            }
            reportCheckoutEvent('payment_return_restore_error', (err && err.message) || orderId);
            return false;
        }
    }

    function safeReturnToStoreUrl(url) {
        return safeNavigationUrl(url);
    }

    function renderSuccessItems(items, currency) {
        const safeItems = Array.isArray(items) ? items : [];
        if (!safeItems.length) {
            return '<p class="success-copy">Your order has been received. Product details are saved with your order.</p>';
        }
        return `<div class="success-items">${safeItems.map(item => {
            const lineCents = Number.isFinite(Number(item.line_cents)) ? Number(item.line_cents) : item.price_cents * item.qty;
            return `<div class="success-item">
                <div class="item-media">${itemMedia(item)}</div>
                <div>
                    <strong>${escapeHtml(item.name)}</strong>
                    <div class="item-meta">${escapeHtml(item.variant || 'Selected item')} · Qty ${escapeHtml(item.qty)}</div>
                </div>
                <div class="item-price">${money(lineCents, currency)}</div>
            </div>`;
        }).join('')}</div>`;
    }

    function renderPaymentSuccessPage(snapshot, result) {
        const root = document.getElementById('checkout-root');
        const steps = document.getElementById('steps-bar');
        const countdown = document.getElementById('checkout-countdown');
        const mobileSummary = document.getElementById('mobile-summary');
        const summaryCard = document.querySelector('.summary-card');
        const grid = document.querySelector('.grid');
        const message = document.getElementById('checkout-message');
        if (message) message.remove();
        if (steps) steps.style.display = 'none';
        if (countdown) countdown.style.display = 'none';
        if (mobileSummary) mobileSummary.style.display = 'none';
        if (summaryCard) summaryCard.style.display = 'none';
        if (grid) {
            grid.style.gridTemplateColumns = 'minmax(0, 820px)';
            grid.style.justifyContent = 'center';
        }
        setText('store-title', 'Order confirmed');
        setText('store-sub', 'Thank you. Your payment has been received and your order is now being prepared.');
        const total = snapshot && snapshot.totals ? snapshot.totals.total_cents : 0;
        const currency = (snapshot && snapshot.currency) || 'USD';
        const returnUrl = safeReturnToStoreUrl(snapshot && snapshot.returnUrl);
        const resultCode = result && (result.result_code || result.code || result.status || '');
        const storeOrder = (result && result.shoplazza_order) || {};
        const storeOrderDisplay = storeOrder.query_code || storeOrder.display_id || storeOrder.order_no || storeOrder.order_id || snapshot.orderId || 'Confirmed';
        const internalReference = snapshot.orderId && snapshot.orderId !== storeOrderDisplay ? snapshot.orderId : '';
        root.innerHTML = `
            <div class="success-page">
                <div class="success-hero">
                    <div class="success-check">✓</div>
                    <h2>Payment successful</h2>
                    <p>We have received your order. A confirmation email will be sent if the store has email notifications enabled.</p>
                </div>
                <div class="success-metrics">
                    <div class="success-metric">
                        <span>Order number</span>
                        <strong>${escapeHtml(storeOrderDisplay)}</strong>
                    </div>
                    <div class="success-metric">
                        <span>Paid amount</span>
                        <strong>${money(total, currency)}</strong>
                    </div>
                </div>
                <div class="success-section">
                    <h3>Items in this order</h3>
                    ${renderSuccessItems(snapshot.items, currency)}
                </div>
                <div class="success-section">
                    <h3>Contact and delivery</h3>
                    <p class="success-copy">
                        ${snapshot.name ? `<strong>${escapeHtml(snapshot.name)}</strong><br>` : ''}
                        ${snapshot.email ? `Email: ${escapeHtml(snapshot.email)}<br>` : ''}
                        ${snapshot.phone ? `Phone: ${escapeHtml(snapshot.phone)}<br>` : ''}
                        ${snapshot.address ? `Ship to: ${escapeHtml(snapshot.address)}` : 'The delivery address has been saved with your order.'}
                    </p>
                </div>
                <div class="success-section">
                    <h3>After-sales support</h3>
                    <p class="success-copy">
                        Please keep this confirmation page for your records. For shipping updates, returns, exchanges, or product support, contact the store with your order number and email address.
                        ${internalReference ? `<br>Payment reference: ${escapeHtml(internalReference)}` : ''}
                        ${resultCode ? `<br>Payment status: ${escapeHtml(resultCode)}` : ''}
                    </p>
                </div>
                <div class="success-actions">
                    ${returnUrl ? `<button type="button" class="btn btn-primary" id="success-return-store">Return to store</button>` : ''}
                    <button type="button" class="btn btn-secondary" id="success-print">Print confirmation</button>
                </div>
                <p class="success-copy" style="margin-top:14px;">You can safely close this page after saving your confirmation.</p>
            </div>`;
        const returnBtn = document.getElementById('success-return-store');
        if (returnBtn && returnUrl) {
            returnBtn.onclick = () => window.location.assign(returnUrl);
        }
        const printBtn = document.getElementById('success-print');
        if (printBtn) printBtn.onclick = () => window.print();
        trackMarketingPurchase(snapshot);
        root.scrollIntoView({ behavior: 'smooth', block: 'start' });
    }

    function scriptOnce(id, src) {
        if (!src || document.getElementById(id)) return;
        const script = document.createElement('script');
        script.id = id;
        script.async = true;
        script.src = src;
        document.head.appendChild(script);
    }

    function loadScriptOnce(id, src) {
        return new Promise((resolve, reject) => {
            if (!src) {
                resolve(false);
                return;
            }
            const existing = document.getElementById(id);
            if (existing) {
                if (existing.dataset.loaded === '1') resolve(true);
                else existing.addEventListener('load', () => resolve(true), { once: true });
                return;
            }
            const script = document.createElement('script');
            script.id = id;
            script.async = true;
            script.src = src;
            script.onload = () => {
                script.dataset.loaded = '1';
                resolve(true);
            };
            script.onerror = () => reject(new Error('script_load_failed'));
            document.head.appendChild(script);
        });
    }

    function installAddressAutocomplete(cfg) {
        const settings = (cfg && cfg.address_autocomplete) || {};
        if (!settings.enabled || settings.provider !== 'google' || !settings.api_key) return;
        const address = document.getElementById('address');
        if (!address || address.dataset.autocompleteReady) return;
        address.dataset.autocompleteReady = 'loading';
        const src = 'https://maps.googleapis.com/maps/api/js?libraries=places&key=' + encodeURIComponent(settings.api_key);
        loadScriptOnce('zf-google-places', src).then(() => {
            if (!window.google || !google.maps || !google.maps.places || !address) return;
            address.dataset.autocompleteReady = '1';
            const autocomplete = new google.maps.places.Autocomplete(address, {
                fields: ['address_components', 'formatted_address'],
                types: ['address']
            });
            autocomplete.addListener('place_changed', () => {
                const place = autocomplete.getPlace() || {};
                const parts = {};
                (place.address_components || []).forEach(component => {
                    (component.types || []).forEach(type => {
                        parts[type] = component;
                    });
                });
                const street = [
                    parts.street_number && parts.street_number.long_name,
                    parts.route && parts.route.long_name
                ].filter(Boolean).join(' ') || place.formatted_address || fieldValue('address');
                const city = (
                    (parts.locality && parts.locality.long_name) ||
                    (parts.postal_town && parts.postal_town.long_name) ||
                    (parts.sublocality && parts.sublocality.long_name) ||
                    ''
                );
                const province = (
                    (parts.administrative_area_level_1 && (parts.administrative_area_level_1.short_name || parts.administrative_area_level_1.long_name)) ||
                    ''
                );
                const postal = (parts.postal_code && parts.postal_code.long_name) || '';
                const countryCode = (parts.country && parts.country.short_name) || '';
                if (street) address.value = street;
                const cityInput = document.getElementById('city');
                const provinceInput = document.getElementById('province');
                if (city && cityInput) cityInput.value = city;
                if (province && provinceInput) provinceInput.value = province;
                if (countryCode) applyCountrySelection(countryByCode(countryCode), { persist: true });
                if (postal) {
                    const zip = document.getElementById('zip');
                    if (zip) zip.value = formatPostalCodeForCountry(countryCode || selectedCountryCode(), postal);
                }
                reportCheckoutEvent('address_autocomplete_selected', countryCode || selectedCountryCode() || '');
                scheduleCheckoutCustomerSave();
            });
        }).catch(() => {
            address.dataset.autocompleteReady = '';
            reportCheckoutEvent('address_autocomplete_error', 'google_places_load');
        });
    }

    function installMarketingPixels(cfg) {
        const pixels = (cfg && cfg.marketing_pixels) || {};
        if (pixels.meta_pixel_id && !window.fbq) {
            const fbq = window.fbq = function () {
                fbq.callMethod ? fbq.callMethod.apply(fbq, arguments) : fbq.queue.push(arguments);
            };
            if (!window._fbq) window._fbq = fbq;
            fbq.push = fbq;
            fbq.loaded = true;
            fbq.version = '2.0';
            fbq.queue = [];
            scriptOnce('zf-meta-pixel', 'https://connect.facebook.net/en_US/fbevents.js');
        }
        if (pixels.meta_pixel_id && window.fbq && !window.__zfMetaPixelInit) {
            window.__zfMetaPixelInit = {};
        }
        if (pixels.meta_pixel_id && window.fbq && !window.__zfMetaPixelInit[pixels.meta_pixel_id]) {
            window.__zfMetaPixelInit[pixels.meta_pixel_id] = true;
            window.fbq('init', pixels.meta_pixel_id);
            window.fbq('trackSingle', pixels.meta_pixel_id, 'PageView');
        }
        if (pixels.tiktok_pixel_id && !window.ttq) {
            const ttq = window.ttq = [];
            ttq.methods = ['page', 'track', 'identify', 'instances', 'debug', 'on', 'off', 'once', 'ready', 'alias', 'group', 'enableCookie', 'disableCookie'];
            ttq.setAndDefer = function (target, method) {
                target[method] = function () { target.push([method].concat([].slice.call(arguments, 0))); };
            };
            for (let i = 0; i < ttq.methods.length; i += 1) ttq.setAndDefer(ttq, ttq.methods[i]);
            ttq.instance = function (name) {
                const instance = ttq._i[name] || [];
                for (let i = 0; i < ttq.methods.length; i += 1) ttq.setAndDefer(instance, ttq.methods[i]);
                return instance;
            };
            ttq.load = function (id) {
                ttq._i = ttq._i || {};
                ttq._i[id] = [];
                ttq._i[id]._u = 'https://analytics.tiktok.com/i18n/pixel/events.js';
                ttq._t = ttq._t || {};
                ttq._t[id] = +new Date();
                ttq._o = ttq._o || {};
                ttq._o[id] = {};
                scriptOnce('zf-tiktok-pixel', 'https://analytics.tiktok.com/i18n/pixel/events.js?sdkid=' + encodeURIComponent(id) + '&lib=ttq');
            };
        }
        if (pixels.tiktok_pixel_id && window.ttq && !window.__zfTiktokPixelInit) window.__zfTiktokPixelInit = {};
        if (pixels.tiktok_pixel_id && window.ttq && !window.__zfTiktokPixelInit[pixels.tiktok_pixel_id]) {
            window.__zfTiktokPixelInit[pixels.tiktok_pixel_id] = true;
            window.ttq.load(pixels.tiktok_pixel_id);
            window.ttq.page();
        }
        if (pixels.google_tag_id) {
            window.dataLayer = window.dataLayer || [];
            window.gtag = window.gtag || function () { window.dataLayer.push(arguments); };
            if (!window.__zfGoogleTagInit) window.__zfGoogleTagInit = {};
            if (!window.__zfGoogleTagInit[pixels.google_tag_id]) {
                window.__zfGoogleTagInit[pixels.google_tag_id] = true;
                scriptOnce('zf-google-tag-' + pixels.google_tag_id.replace(/[^A-Za-z0-9_-]/g, ''), 'https://www.googletagmanager.com/gtag/js?id=' + encodeURIComponent(pixels.google_tag_id));
                window.gtag('js', new Date());
                window.gtag('config', pixels.google_tag_id);
            }
        }
    }

    function trackMarketingPurchase(snapshot) {
        const pixels = (currentConfig && currentConfig.marketing_pixels) || {};
        if (!snapshot || !snapshot.orderId) return;
        const totalCents = snapshot.totals ? Number(snapshot.totals.total_cents || 0) : 0;
        const value = Math.max(0, totalCents) / 100;
        const currency = snapshot.currency || 'USD';
        const eventId = 'purchase_' + snapshot.orderId;
        const storageKey = 'zf_purchase_pixel_' + activeBranchSlug + '_' + snapshot.orderId;
        try {
            if (sessionStorage.getItem(storageKey) === '1') return;
            sessionStorage.setItem(storageKey, '1');
        } catch (_) {}
        const contents = (snapshot.items || []).map(item => ({
            id: item.variant_id || item.product_id || item.id,
            quantity: item.qty,
            item_price: (Number(item.line_cents || item.price_cents || 0) / Math.max(1, Number(item.qty || 1))) / 100
        })).filter(item => item.id);
        const contentIds = contents.map(item => item.id);
        try {
            if (pixels.meta_pixel_id && window.fbq) {
                window.fbq('trackSingle', pixels.meta_pixel_id, 'Purchase', {
                    value,
                    currency,
                    content_ids: contentIds,
                    contents,
                    content_type: 'product'
                }, { eventID: eventId });
            }
        } catch (e) {
            console.warn('Meta purchase pixel failed:', e.message);
        }
        try {
            if (pixels.tiktok_pixel_id && window.ttq) {
                window.ttq.track('CompletePayment', {
                    value,
                    currency,
                    content_id: contentIds.join(','),
                    contents,
                    description: 'Checkout purchase'
                }, { event_id: eventId });
            }
        } catch (e) {
            console.warn('TikTok purchase pixel failed:', e.message);
        }
        try {
            if (pixels.google_tag_id && window.gtag) {
                const items = (snapshot.items || []).map(item => ({
                    item_id: item.variant_id || item.product_id || item.id,
                    item_name: item.name,
                    quantity: item.qty,
                    price: (Number(item.line_cents || item.price_cents || 0) / Math.max(1, Number(item.qty || 1))) / 100
                }));
                window.gtag('event', 'purchase', {
                    transaction_id: snapshot.orderId,
                    value,
                    currency,
                    items
                });
                if (pixels.google_ads_send_to) {
                    window.gtag('event', 'conversion', {
                        send_to: pixels.google_ads_send_to,
                        transaction_id: snapshot.orderId,
                        value,
                        currency
                    });
                }
            }
        } catch (e) {
            console.warn('Google purchase pixel failed:', e.message);
        }
    }

    const paymentMessageMap = {
        SUCCEEDED: 'Payment succeeded. Your order has been received.',
        SUCCESS: 'Payment succeeded. Your order has been received.',
        PENDING: 'Your payment is still processing. Please do not retry yet; refresh or wait for confirmation.',
        PROCESSING: 'Your payment is still processing. Please do not retry yet; refresh or wait for confirmation.',
        THREEDS_REQUIRED: 'Bank verification is required. Please complete the verification step.',
        VALIDATION_ERROR: 'Some payment details are invalid. Please review your card and billing information.',
        INCORRECT_NUMBER: 'The card number appears to be incorrect. Please check it and try again.',
        INCORRECT_CVC: 'The security code appears to be incorrect. Please check the CVC and try again.',
        EXPIRED_CARD: 'This card has expired. Please use a different card.',
        UNSUPPORTED_CARD: 'This card type is not supported. Please use a different card.',
        INSUFFICIENT_FUNDS: 'The card has insufficient funds. Please use another card or contact your bank.',
        CARD_DECLINED: 'Your bank declined the payment. Please use another card or contact your bank.',
        GENERIC_DECLINE: 'Your bank declined the payment. Please use another card or contact your bank.',
        DO_NOT_HONOR: 'Your bank declined the payment. Please use another card or contact your bank.',
        LOST_CARD: 'This card cannot be used. Please use a different card.',
        STOLEN_CARD: 'This card cannot be used. Please use a different card.',
        CARD_VELOCITY_EXCEEDED: 'This card has reached its payment limit. Please use another card or try again later.',
        RATE_LIMITED: 'Too many attempts. Please wait a few minutes before trying again.',
        DUPLICATE_REQUEST: 'This payment request was already submitted. Please wait for the result before trying again.',
        PROCESSING_ERROR: 'The payment could not be processed right now. Please try again or use another card.',
        REQUEST_FAILED: 'We could not reach the payment processor. Please check your connection and try again.',
        FAILED: 'Payment failed. Please use another card or try again.',
        FAILURE: 'Payment failed. Please use another card or try again.',
        UNKNOWN: 'Payment failed. Please use another card or try again.'
    };

    function normalizePaymentCode(value) {
        return String(value || '').trim().toUpperCase().replace(/[\s-]+/g, '_');
    }

    function publicGatewayMessage(message) {
        const text = String(message || '').replace(/\s+/g, ' ').trim();
        if (!text) return '';
        if (/exception|traceback|stack|sql|database|token|private|signature|json|internal/i.test(text)) return '';
        return text.slice(0, 180);
    }

    function paymentDisplay(result, fallback) {
        const code = normalizePaymentCode(result && (result.result_code || result.code || result.status));
        const mapped = paymentMessageMap[code];
        const gatewayMessage = publicGatewayMessage(result && (result.result_message || result.message || result.details));
        const genericFailure = code === 'FAILED' || code === 'FAILURE' || code === 'UNKNOWN' || !code;
        const message = (genericFailure && gatewayMessage) ? gatewayMessage : (mapped || gatewayMessage || fallback || paymentMessageMap.UNKNOWN);
        if (code === 'SUCCEEDED' || code === 'SUCCESS') return { type: 'success', message };
        if (code === 'PENDING' || code === 'PROCESSING' || code === 'THREEDS_REQUIRED') return { type: 'pending', message };
        return { type: 'error', message };
    }

    function paymentHasGatewayReference(result) {
        return !!(result && (result.payment_id || result.provider_order_id || result.transaction_id));
    }

    function paymentFailureGuidance(result, display, response) {
        const code = normalizePaymentCode(result && (result.result_code || result.code || result.status));
        if (response && response.status >= 500) {
            return 'Payment service is temporarily unavailable. Your payment was not submitted. Please try again in a moment.';
        }
        if (!paymentHasGatewayReference(result) && (code === 'FAILED' || code === 'FAILURE' || code === 'UNKNOWN' || !code)) {
            return (display && display.message && display.message !== paymentMessageMap.UNKNOWN)
                ? display.message
                : 'Payment could not be submitted to the payment processor. Please check your details and try again.';
        }
        return (display && display.message) || 'Payment was not completed. Please check your card details or try another card.';
    }

    function paymentErrorDisplay(data, response) {
        const err = data && data.error;
        if (typeof err === 'string') {
            return paymentDisplay({ result_message: err }, response && response.status >= 500 ? 'Payment service is temporarily unavailable. Please try again later.' : paymentMessageMap.UNKNOWN);
        }
        return paymentDisplay(err || data, response && response.status >= 500 ? 'Payment service is temporarily unavailable. Please try again later.' : paymentMessageMap.UNKNOWN);
    }

    function pollCheckoutPaymentStatus(orderId, snapshot, btn, originalText) {
        let attempts = 0;
        const statusUrl = '/api/v1/payment/status/' + encodeURIComponent(orderId);
        function unlockWith(type, message) {
            checkoutPaymentInFlight = false;
            if (btn) {
                btn.disabled = false;
                btn.textContent = originalText || 'Pay securely';
            }
            showInlineResult(type, message);
        }
        function lockWith(message) {
            checkoutPaymentInFlight = true;
            if (btn) {
                btn.disabled = true;
                btn.textContent = 'Confirming payment...';
            }
            showInlineResult('pending', message);
        }
        function poll() {
            attempts += 1;
            fetchWithTimeout(statusUrl, { cache: 'no-store', credentials: 'same-origin' }, 12000)
                .then(resp => {
                    if (!resp.ok) {
                        const err = new Error('status_http_' + resp.status);
                        err.status = resp.status;
                        throw err;
                    }
                    return resp.json();
                })
                .then(data => {
                    if (!data || data.ok === false) throw new Error((data && data.error) || 'status_not_ok');
                    const result = data && data.data && data.data.result ? data.data.result : {};
                    const code = normalizePaymentCode(result.result_code || result.status);
                    if (code === 'SUCCEEDED' || code === 'SUCCESS') {
                        renderPaymentSuccessPage(snapshot, result);
                        return;
                    }
                    if (code === 'FAILED' || code === 'FAILURE' || code === 'DECLINED' || code === 'CANCELLED' || code === 'THREEDS_EXPIRED') {
                        unlockWith('error', paymentDisplay(result).message);
                        return;
                    }
                    if (code === 'THREEDS_REQUIRED' && result.next_action && result.next_action.redirect_url) {
                        if (btn) btn.textContent = 'Complete bank verification';
                        redirectToPaymentVerification(ensureBridgeVerificationUrl(result.next_action.redirect_url, orderId), orderId);
                        return;
                    }
                    if (attempts < 120) {
                        setTimeout(poll, attempts < 15 ? 2000 : 5000);
                    } else {
                        lockWith('Payment is still being confirmed. Please contact support with order reference ' + orderId + ' before trying another payment.');
                    }
                })
                .catch((err) => {
                    if (err && err.status === 404) {
                        unlockWith('error', 'Payment was not submitted. Please check your connection and try again.');
                        return;
                    }
                    if (attempts < 3) {
                        setTimeout(poll, 5000);
                    } else {
                        lockWith('We could not confirm this payment status yet. Please contact support with order reference ' + orderId + ' before trying another payment.');
                    }
                });
        }
        setTimeout(poll, 1200);
    }

    function browserInfo() {
        const screenObj = window.screen || {};
        let javaEnabled = false;
        try {
            javaEnabled = !!(navigator.javaEnabled && navigator.javaEnabled());
        } catch (_) {}
        return {
            user_agent: navigator.userAgent || '',
            accept_header: 'text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8',
            accept_language: navigator.languages && navigator.languages.length ? navigator.languages.join(',') : (navigator.language || ''),
            language: navigator.language || '',
            color_depth: screenObj.colorDepth || '',
            screen_height: screenObj.height || '',
            screen_width: screenObj.width || '',
            time_zone_offset: new Date().getTimezoneOffset(),
            java_enabled: javaEnabled,
            java_script_enabled: true,
            javascript_enabled: true
        };
    }

    async function submitCheckoutPayment(btn) {
        clearFieldErrors();
        if (checkoutExpired) {
            showValidationError('This checkout session has expired. Please return to the store and start checkout again.', []);
            return;
        }
        if (checkoutPaymentInFlight) {
            showInlineResult('pending', 'Payment is already being processed. Please wait for bank verification to finish.');
            return;
        }
        const requestItems = checkoutPayloadItems();
        if (!requestItems.length) {
            reportCheckoutEvent('payment_validation_error', 'cart_items_missing');
            showInlineResult('error', 'Cart items are required before payment.');
            return;
        }
        const fullName = fieldValue('name');
        const exp = expiryParts(fieldValue('exp'));
        const cardNumber = digits(fieldValue('card'));
        const cvv = digits(fieldValue('cvv'));
        const countryCode = selectedCountryCode();
        if (!fullName || !fieldValue('email') || !fieldValue('phone') || !fieldValue('address') || !fieldValue('city') || !fieldValue('zip')) {
            reportCheckoutEvent('payment_validation_error', 'contact_shipping_missing');
            showValidationError('Please complete contact and shipping details.', ['email', 'name', 'phone', 'address', 'city', 'zip'].filter(id => !fieldValue(id)));
            return;
        }
        if (!countryCode) {
            reportCheckoutEvent('payment_validation_error', 'country_invalid');
            showValidationError('Please select a valid country or region from the list.', ['country-name']);
            return;
        }
        if (provinceRequiredForCountry(countryCode) && !fieldValue('province')) {
            reportCheckoutEvent('payment_validation_error', 'province_missing');
            showValidationError('Please enter your state or province for billing verification.', ['province']);
            return;
        }
        if (!cardNumber || !cvv) {
            reportCheckoutEvent('payment_validation_error', 'card_missing');
            showValidationError('Please complete card number and security code.', [!cardNumber ? 'card' : '', !cvv ? 'cvv' : ''].filter(Boolean));
            return;
        }
        const cardValidation = cardNumberValidation(cardNumber);
        if (!cardValidation.ok) {
            reportCheckoutEvent('payment_validation_error', 'card_number_' + cardValidation.reason);
            const message = cardValidation.reason === 'length'
                ? 'Please enter the full credit card number.'
                : 'The card number appears to be incorrect. Please check it and try again.';
            showValidationError(message, ['card']);
            return;
        }
        if (!exp) {
            reportCheckoutEvent('payment_validation_error', 'expiry_invalid');
            showValidationError('Please enter a valid card expiry date in MM / YY format.', ['exp']);
            return;
        }
        const original = btn.textContent;
        let verificationRedirecting = false;
        let keepPaymentLocked = false;
        checkoutPaymentInFlight = true;
        btn.disabled = true;
        btn.textContent = 'Processing...';

        try {
        await saveCheckoutCustomer({ force: true });
        const holder = splitName(fullName);
        const orderId = 'HC' + Date.now() + Math.random().toString(16).slice(2, 8).toUpperCase();
        const confirmationSnapshot = customerConfirmationSnapshot(orderId);
        const paymentReturnUrl = new URL('/payment-return', window.location.origin);
        paymentReturnUrl.searchParams.set('merchant_order_id', orderId);
        const payload = {
            branch_slug: activeBranchSlug,
            checkout_session_id: currentSessionId,
            shoplazza_items: requestItems,
            order: {
                merchant_order_id: orderId,
                payment_amount: {
                    currency: currentCurrency,
                    value: currentTotals ? currentTotals.charge_total_cents : 0
                },
                payment_method: {
                    payment_type: 'CARD',
                    payment_data: {
                        card_number: cardNumber,
                        cvv,
                        expiry_month: exp.month,
                        expiry_year: exp.year,
                        card_holder_name: holder,
                        country: countryCode || 'US',
                        requires_3ds: false,
                        billing_address: {
                            address1: fieldValue('address'),
                            city: fieldValue('city'),
                            state: fieldValue('province'),
                            country: countryCode || 'US',
                            zip_code: fieldValue('zip')
                        }
                    }
                },
                shipping: {
                    shipping_name: holder,
                    shipping_address: {
                        address1: fieldValue('address'),
                        city: fieldValue('city'),
                        state: fieldValue('province'),
                        country: countryCode || 'US',
                        zip_code: fieldValue('zip')
                    },
                    email: fieldValue('email'),
                    phone: fieldValue('phone')
                }
            },
            env: { browser_info: browserInfo() },
            redirect_url: paymentReturnUrl.toString()
        };

        reportCheckoutEvent('payment_submit', orderId);
            const response = await fetchWithTimeout('/api/v1/payment', {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify(payload)
            }, 45000);
            const data = await response.json().catch(() => ({}));
            if (!response.ok || data.error) {
                if (response.status === 409 && data && data.merchant_order_id) {
                    keepPaymentLocked = true;
                    btn.textContent = 'Confirming payment...';
                    showInlineResult('pending', 'This checkout already has a payment in progress. We are checking the latest status.');
                    pollCheckoutPaymentStatus(data.merchant_order_id, Object.assign({}, confirmationSnapshot, { orderId: data.merchant_order_id }), btn, original);
                    return;
                }
                const display = paymentErrorDisplay(data, response);
                reportCheckoutEvent('payment_failed', display.message);
                if (display.type === 'error') {
                    const source = data && typeof data.error === 'object' ? data.error : data;
                    const message = paymentFailureGuidance(source, display, response);
                    const gatewayReached = paymentHasGatewayReference(source);
                    showValidationError(gatewayReached ? (message + ' Try another card or check your card details.') : message, gatewayReached ? ['card'] : []);
                } else {
                    showInlineResult(display.type, display.message);
                }
                return;
            }
            const result = data.data && data.data.result ? data.data.result : {};
            const nextAction = result.next_action || (data.data && data.data.next_action) || {};
            if (nextAction.redirect_url) {
                verificationRedirecting = true;
                keepPaymentLocked = true;
                btn.textContent = 'Complete bank verification';
                redirectToPaymentVerification(paymentVerifyBridgeUrl(orderId), orderId);
                return;
            }
            const display = paymentDisplay(result);
            if (display.type === 'success') {
                keepPaymentLocked = true;
                reportCheckoutEvent('payment_success', orderId);
                renderPaymentSuccessPage(confirmationSnapshot, result);
                return;
            }
            if (display.type === 'pending') {
                keepPaymentLocked = true;
                btn.textContent = 'Confirming payment...';
                showInlineResult('pending', display.message + ' Do not submit another payment.');
                pollCheckoutPaymentStatus(orderId, confirmationSnapshot, btn, original);
                return;
            }
            reportCheckoutEvent('payment_failed', display.message);
            if (display.type === 'error') {
                const message = paymentFailureGuidance(result, display);
                const gatewayReached = paymentHasGatewayReference(result);
                showValidationError(gatewayReached ? (message + ' Try another card or check your card details.') : message, gatewayReached ? ['card'] : []);
            } else {
                showInlineResult(display.type, display.message);
            }
        } catch (e) {
            reportCheckoutEvent('payment_network_error', e && e.message ? e.message : 'network');
            keepPaymentLocked = true;
            btn.textContent = 'Confirming payment...';
            showInlineResult('pending', 'Your payment request may still be processing. Please keep this page open while we confirm the result.');
            pollCheckoutPaymentStatus(orderId, confirmationSnapshot, btn, original);
        } finally {
            if (verificationRedirecting) {
                btn.disabled = true;
                btn.textContent = 'Complete bank verification';
            } else if (keepPaymentLocked) {
                btn.disabled = true;
            } else {
                checkoutPaymentInFlight = false;
                btn.disabled = false;
                btn.textContent = original;
            }
        }
    }

    function renderSingleStep(cfg) {
        const root = document.getElementById('checkout-root');
        root.innerHTML = `
            <div class="step-panel active" data-step="1">
                <div class="section">
                    <div class="section-title">Contact & shipping <span class="pill">Step 1</span></div>
                    ${addressFields()}
                </div>
                <div class="section">
                    <div class="section-title">Delivery <span class="pill">Fixed rate</span></div>
                    ${shippingChoice(cfg)}
                </div>
                <div class="section">
                    <div class="section-title">Payment <span class="pill">Secure</span></div>
                    ${paymentShell()}
                </div>
                <button type="button" class="btn btn-primary checkout-pay-btn">Pay securely</button>
            </div>`;
        wirePaymentButtons();
    }

    function renderSteps(cfg) {
        const bar = document.getElementById('steps-bar');
        bar.style.display = 'flex';
        bar.innerHTML = `
            <span class="active" data-i="0">Contact</span>
            <span data-i="1">Shipping</span>
            <span data-i="2">Payment</span>`;
        const root = document.getElementById('checkout-root');
        root.innerHTML = `
            <div class="step-panel active" data-step="0">
                <div class="section">
                    <div class="section-title">Contact <span class="pill">01</span></div>
                    <label>Email</label>
                    <input type="email" id="email" placeholder="you@example.com" required>
                </div>
                <button type="button" class="btn btn-primary" id="btn-next-0">Continue to shipping</button>
            </div>
            <div class="step-panel" data-step="1">
                <div class="section">
                    <div class="section-title">Shipping address <span class="pill">02</span></div>
                    ${addressFields()}
                </div>
                <div class="section">
                    <div class="section-title">Delivery <span class="pill">Fixed rate</span></div>
                    ${shippingChoice(cfg)}
                </div>
                <button type="button" class="btn btn-primary" id="btn-next-1">Continue to payment</button>
                <button type="button" class="btn btn-secondary" id="btn-back-1">Back</button>
            </div>
            <div class="step-panel" data-step="2">
                <div class="section">
                    <div class="section-title">Payment <span class="pill">03</span></div>
                    ${paymentShell()}
                </div>
                <button type="button" class="btn btn-primary checkout-pay-btn">Pay securely</button>
                <button type="button" class="btn btn-secondary" id="btn-back-2">Back</button>
            </div>`;
        let cur = 0;
        function go(n) {
            cur = n;
            root.querySelectorAll('.step-panel').forEach((p, i) => p.classList.toggle('active', i === n));
            bar.querySelectorAll('span').forEach((s, i) => s.classList.toggle('active', i === n));
        }
        document.getElementById('btn-next-0').onclick = () => {
            saveCheckoutCustomer({ force: true });
            go(1);
        };
        document.getElementById('btn-next-1').onclick = () => {
            saveCheckoutCustomer({ force: true });
            go(2);
        };
        document.getElementById('btn-back-1').onclick = () => go(0);
        document.getElementById('btn-back-2').onclick = () => go(1);
        wirePaymentButtons();
    }

    function wirePaymentButtons() {
        installPaymentInputFormatting();
        installCountryDefault();
        installAddressAssist();
        ['email', 'name', 'address', 'city', 'province', 'phone', 'zip', 'country-name'].forEach(id => {
            document.querySelectorAll('#' + id).forEach(input => {
                input.addEventListener('input', scheduleCheckoutCustomerSave);
                input.addEventListener('change', scheduleCheckoutCustomerSave);
                input.addEventListener('blur', () => saveCheckoutCustomer());
            });
        });
        document.querySelectorAll('.checkout-pay-btn').forEach(btn => {
            btn.onclick = () => submitCheckoutPayment(btn);
        });
    }

    function renderCheckoutForm(cfg) {
        if (cfg.checkout_layout === 'steps') renderSteps(cfg);
        else renderSingleStep(cfg);
        prefillCheckoutCustomer(cfg);
        installAddressAutocomplete(cfg);
        applyCheckoutExpiredState();
    }

    function renderCheckoutLoadError(message) {
        const root = document.getElementById('checkout-root');
        const returnUrl = safeNavigationUrl((currentConfig && currentConfig.return_url) || document.referrer);
        if (!root) return;
        root.innerHTML = `<div class="step-panel active">
            <div class="section">
                <div class="section-title">Checkout needs to be refreshed</div>
                <p class="muted">${escapeHtml(message || 'This checkout link is no longer available. Please return to the store and start checkout again.')}</p>
                ${returnUrl ? `<button type="button" class="btn btn-primary" id="checkout-restart-link">Return to store</button>` : ''}
            </div>
        </div>`;
        const btn = document.getElementById('checkout-restart-link');
        if (btn && returnUrl) btn.onclick = () => window.location.assign(returnUrl);
    }

    function enterPaymentConfirmingView() {
        const countdown = document.getElementById('checkout-countdown');
        const steps = document.getElementById('steps-bar');
        if (countdown) countdown.style.display = 'none';
        if (steps) steps.style.display = 'none';
        const root = document.getElementById('checkout-root');
        if (root) {
            root.innerHTML = '<div class="step-panel active"><div class="section"><div class="section-title">Confirming your payment</div><p class="muted">Please keep this page open while we confirm your payment result. Do not refresh or submit another payment.</p></div></div>';
        }
    }

    async function init() {
        if (!activeBranchSlug) {
            renderCheckoutLoadError('Invalid checkout link. Please return to the store and start checkout again.');
            return;
        }
        if (paymentReturnMode()) {
            enterPaymentConfirmingView();
        }
        let cfg;
        currentSessionId = sessionToken();
        try {
            const endpoint = currentSessionId
                ? '/api/v1/checkout/session/' + encodeURIComponent(currentSessionId)
                : '/api/v1/checkout/config?branch=' + encodeURIComponent(activeBranchSlug);
            const r = await fetchWithTimeout(endpoint, { cache: 'no-store', credentials: 'same-origin' }, 18000);
            cfg = await r.json();
            if (!r.ok) throw new Error(cfg.error || 'config failed');
            if (cfg.branch || cfg.branch_slug) {
                activeBranchSlug = cfg.branch || cfg.branch_slug;
            }
            currentConfig = cfg;
            reportCheckoutEvent('checkout_page_view', currentSessionId || 'config');
        } catch (e) {
            renderCheckoutLoadError(e.message || 'Unable to load checkout settings.');
            return;
        }
        document.getElementById('store-title').textContent = cfg.branch_name || 'Checkout';
        renderTrustContent(cfg);
        installMarketingPixels(cfg);
        const restoringPaymentReturn = !!paymentReturnOrderId();
        const paidSession = String(cfg.status || '').toLowerCase() === 'paid';
        if (!restoringPaymentReturn && !paidSession) {
            startCountdown(cfg);
            installExitOffer(cfg);
        }
        if (paidSession) {
            const root = document.getElementById('checkout-root');
            if (root) {
                root.innerHTML = '<div class="step-panel active"><div class="section"><div class="section-title">Order confirmation</div><p class="muted">Loading your payment confirmation.</p></div></div>';
            }
        } else if (restoringPaymentReturn) {
            const root = document.getElementById('checkout-root');
            if (root) {
                root.innerHTML = '<div class="step-panel active"><div class="section"><div class="section-title">Order confirmation</div><p class="muted">Confirming your payment result. Please keep this page open.</p></div></div>';
            }
        } else {
            renderCheckoutForm(cfg);
        }
        await updateOrderSummary(cfg);
        if (paidSession) {
            const orderId = (cfg.payment_order && cfg.payment_order.merchant_order_id) || paymentReturnOrderId() || 'Confirmed';
            let result = {
                result_code: 'SUCCEEDED',
                status: 'SUCCEEDED',
                result_message: 'Payment succeeded. Your order has been received.'
            };
            if (orderId && orderId !== 'Confirmed') {
                try {
                    const response = await fetchWithTimeout('/api/v1/payment/status/' + encodeURIComponent(orderId), {
                        cache: 'no-store',
                        credentials: 'same-origin'
                    }, 12000);
                    const data = await response.json().catch(() => ({}));
                    if (response.ok && data && data.data && data.data.result) result = data.data.result;
                } catch (_) {}
            }
            renderPaymentSuccessPage(customerConfirmationSnapshotFromConfig(cfg, orderId), result);
            return;
        }
        if (restoringPaymentReturn) await restorePaymentReturnStatus(cfg);
    }

    init();
})();
