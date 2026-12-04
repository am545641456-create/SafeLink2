/**
 * SafeLink - فحص الروابط
 * منطق الفحص يعتمد على قواعد لتحليل الرابط وإعطاء تقييم مبدئي.
 */

const urlInput = document.getElementById('urlInput');
const scanBtn = document.getElementById('scanBtn');
const clearBtn = document.getElementById('clearBtn');
const resultBox = document.getElementById('resultBox');
const resultIcon = document.getElementById('resultIcon');
const resStatus = document.getElementById('resStatus');
const resDesc = document.getElementById('resDesc');
const riskLevel = document.getElementById('riskLevel');
const protocolVal = document.getElementById('protocolVal');
const hostVal = document.getElementById('hostVal');
const flagsVal = document.getElementById('flagsVal');
const scoreText = document.getElementById('scoreText');
const riskBar = document.getElementById('riskBar');
const reasonsList = document.getElementById('reasonsList');
const copyReportBtn = document.getElementById('copyReportBtn');

const dInput = document.getElementById('dInput');
const dNormalized = document.getElementById('dNormalized');
const dHost = document.getElementById('dHost');
const dPath = document.getElementById('dPath');
const dPort = document.getElementById('dPort');
const dLength = document.getElementById('dLength');

const statRules = document.getElementById('statRules');
const statChecks = document.getElementById('statChecks');
const statAlerts = document.getElementById('statAlerts');

const historyBody = document.getElementById('historyBody');
const clearHistoryBtn = document.getElementById('clearHistoryBtn');
const exampleBtns = document.querySelectorAll('.example-btn');

const HISTORY_KEY = 'safelink_history_v2';
const MAX_HISTORY = 8;
const RULES_COUNT = 14;

let lastReportText = '';

// كلمات شائعة تظهر في روابط التصيد
const SUSPICIOUS_WORDS = [
    'free', 'gift', 'win', 'winner', 'prize', 'bonus', 'promo',
    'login', 'signin', 'verify', 'verification', 'update', 'secure', 'security',
    'account', 'confirm', 'password', 'pass', 'bank', 'paypal',
    'support', 'service', 'urgent', 'alert', 'suspend', 'locked',
    'wallet', 'crypto', 'claim', 'reward'
];

const URGENT_WORDS = ['urgent', 'immediately', 'suspend', 'locked', 'verify-now', 'act-now', 'limited'];

const SHORTENERS = [
    'bit.ly', 'tinyurl.com', 't.co', 'goo.gl', 'is.gd', 'cutt.ly',
    'rebrand.ly', 'ow.ly', 'rb.gy', 'tiny.cc', 'shorturl.at'
];

const SUSPICIOUS_TLDS = [
    '.xyz', '.top', '.click', '.tk', '.ml', '.ga', '.cf', '.gq',
    '.zip', '.mov', '.country', '.stream', '.download', '.gives', '.fit'
];

const TRUSTED_HINT_DOMAINS = [
    'google.com', 'youtube.com', 'microsoft.com', 'apple.com',
    'github.com', 'wikipedia.org', 'mozilla.org', 'linkedin.com'
];

function normalizeUrl(input) {
    const trimmed = input.trim();
    if (!trimmed) return '';
    if (/^[a-zA-Z][a-zA-Z0-9+.-]*:\/\//.test(trimmed)) {
        return trimmed;
    }
    // إذا المستخدم كتب النطاق فقط نضيف http حتى نقدر نفحصه
    return 'http://' + trimmed;
}

function isIPv4(hostname) {
    const parts = hostname.split('.');
    if (parts.length !== 4) return false;
    return parts.every(p => /^\d{1,3}$/.test(p) && Number(p) >= 0 && Number(p) <= 255);
}

function isLocalHost(hostname) {
    return hostname === 'localhost' || hostname === '127.0.0.1' || hostname === '::1';
}

function getHostLabel(hostname) {
    return hostname.replace(/^www\./i, '');
}

function countChar(str, ch) {
    let count = 0;
    for (let i = 0; i < str.length; i++) {
        if (str[i] === ch) count++;
    }
    return count;
}

function countEncodedChars(url) {
    const matches = url.match(/%[0-9a-fA-F]{2}/g);
    return matches ? matches.length : 0;
}

function clamp(num, min, max) {
    return Math.min(max, Math.max(min, num));
}

function formatTime(date) {
    return date.toLocaleTimeString('ar-EG', { hour: '2-digit', minute: '2-digit' });
}

function setDetail(el, value) {
    el.textContent = value && String(value).trim() ? value : '-';
}

function clearDetails() {
    setDetail(dInput, '-');
    setDetail(dNormalized, '-');
    setDetail(dHost, '-');
    setDetail(dPath, '-');
    setDetail(dPort, '-');
    setDetail(dLength, '-');
}

function fillDetails(raw, normalized, parsed) {
    setDetail(dInput, raw);
    setDetail(dNormalized, normalized);
    if (!parsed) {
        setDetail(dHost, '-');
        setDetail(dPath, '-');
        setDetail(dPort, '-');
        setDetail(dLength, normalized ? String(normalized.length) + ' حرف' : '-');
        return;
    }
    setDetail(dHost, parsed.hostname || '-');
    const path = (parsed.pathname || '/') + (parsed.search || '');
    setDetail(dPath, path);
    setDetail(dPort, parsed.port || (parsed.protocol === 'https:' ? '443 (افتراضي)' : parsed.protocol === 'http:' ? '80 (افتراضي)' : '-'));
    setDetail(dLength, parsed.href.length + ' حرف');
}

function analyzeUrl(rawInput) {
    const raw = rawInput.trim();
    const normalized = normalizeUrl(raw);
    const reasons = [];
    let score = 0;
    let flags = 0;

    let parsed = null;
    try {
        parsed = new URL(normalized);
    } catch (e) {
        return {
            ok: false,
            state: 'state-warn',
            icon: '?',
            status: 'الرابط غير صالح',
            desc: 'تأكد من كتابة الرابط بشكل صحيح. مثال: https://example.com',
            risk: 'غير معروف',
            protocol: '-',
            host: '-',
            score: 0,
            flags: 0,
            reasons: [
                { type: 'warn', text: 'تعذر قراءة الرابط. قد تكون الصيغة غير صحيحة.' }
            ],
            raw,
            normalized,
            parsed: null
        };
    }

    const href = parsed.href;
    const fullLower = href.toLowerCase();
    const hostname = (parsed.hostname || '').toLowerCase();
    const hostLabel = getHostLabel(hostname);
    const protocol = parsed.protocol.replace(':', '').toUpperCase();
    const isHttps = parsed.protocol === 'https:';
    const isHttp = parsed.protocol === 'http:';
    const isTrustedExample = TRUSTED_HINT_DOMAINS.some(d => hostname === d || hostname.endsWith('.' + d));

    function add(points, type, text) {
        score += points;
        if (points > 0) flags += 1;
        reasons.push({ type, text });
    }

    // 1) البروتوكول
    if (isHttps) {
        add(0, 'good', 'يستخدم HTTPS (اتصال مشفر).');
    } else if (isHttp) {
        add(18, 'bad', 'يستخدم HTTP بدون تشفير، وهذا يقلل الأمان.');
    } else {
        add(10, 'warn', `البروتوكول (${protocol}) غير شائع لصفحات الويب العادية.`);
    }

    // 2) كلمات مشبوهة
    const foundWords = SUSPICIOUS_WORDS.filter(word => fullLower.includes(word));
    if (foundWords.length > 0) {
        const points = Math.min(20, 8 + (foundWords.length - 1) * 3);
        add(points, 'bad', `يحتوي على كلمات شائعة في روابط التصيد: ${foundWords.slice(0, 6).join(', ')}${foundWords.length > 6 ? ' ...' : ''}.`);
    } else {
        add(0, 'good', 'لم يتم رصد كلمات تصيد واضحة داخل الرابط.');
    }

    // 3) كلمات استعجال/إيقاع
    const foundUrgent = URGENT_WORDS.filter(w => fullLower.includes(w));
    if (foundUrgent.length > 0) {
        add(8, 'warn', `يحتوي على كلمات توحي بالاستعجال: ${foundUrgent.join(', ')}.`);
    }

    // 4) طول الرابط
    if (href.length > 140) {
        add(12, 'bad', `الرابط طويل جداً (${href.length} حرف) وقد يُستخدم لإخفاء التفاصيل.`);
    } else if (href.length > 90) {
        add(6, 'warn', `الرابط طويل نسبياً (${href.length} حرف).`);
    } else {
        add(0, 'good', `طول الرابط ضمن النطاق الطبيعي (${href.length} حرف).`);
    }

    // 5) IP بدل نطاق
    if (isIPv4(hostname)) {
        add(20, 'bad', 'الرابط يستخدم عنوان IP بدلاً من اسم نطاق، وهذا غير معتاد للمواقع الموثوقة.');
    } else if (isLocalHost(hostname)) {
        add(0, 'warn', 'الرابط يشير إلى عنوان محلي (Localhost) مخصص للاختبار.');
    }

    // 6) رمز @
    if (raw.includes('@') || href.includes('@')) {
        add(18, 'bad', 'الرابط يحتوي على الرمز @ وقد يُستخدم لخداع المستخدم بعنوان الوجهة.');
    }

    // 7) عدد النطاقات الفرعية
    const hostParts = hostname.split('.').filter(Boolean);
    if (hostParts.length >= 5) {
        add(10, 'warn', `اسم النطاق يحتوي على نطاقات فرعية كثيرة (${hostParts.length} أجزاء).`);
    } else if (hostParts.length === 4) {
        add(4, 'warn', 'اسم النطاق يحتوي على عدة نطاقات فرعية، يُفضل التحقق منه جيداً.');
    }

    // 8) شرطات كثيرة
    const hyphens = countChar(hostname, '-');
    if (hyphens >= 4) {
        add(10, 'warn', `اسم النطاق يحتوي على عدد كبير من الشرطات (${hyphens}).`);
    } else if (hyphens >= 2) {
        add(4, 'warn', `اسم النطاق يحتوي على شرطات متعددة (${hyphens}).`);
    }

    // 9) امتداد نطاق مشبوه
    const matchedTld = SUSPICIOUS_TLDS.find(tld => hostname.endsWith(tld));
    if (matchedTld) {
        add(8, 'warn', `امتداد النطاق (${matchedTld}) يُستخدم كثيراً في روابط مشبوهة.`);
    }

    // 10) روابط اختصار
    const shortener = SHORTENERS.find(s => hostname === s || hostname.endsWith('.' + s));
    if (shortener) {
        add(12, 'warn', `الرابط يستخدم خدمة اختصار (${shortener}) مما يخفي الوجهة الحقيقية.`);
    }

    // 11) كثرة الأرقام في الدومين
    const digitsInHost = (hostname.match(/\d/g) || []).length;
    if (digitsInHost >= 6) {
        add(8, 'warn', 'اسم النطاق يحتوي على أرقام كثيرة بشكل غير معتاد.');
    }

    // 12) منفذ غير معتاد
    if (parsed.port) {
        const p = Number(parsed.port);
        const common = [80, 443];
        if (!common.includes(p)) {
            add(6, 'warn', `يستخدم منفذ غير شائع (${parsed.port}).`);
        }
    }

    // 13) معاملات كثيرة أو رموز مشفرة كثيرة
    const params = Array.from(parsed.searchParams.keys());
    if (params.length >= 6) {
        add(8, 'warn', `الرابط يحتوي على عدد كبير من المعلمات (${params.length}).`);
    }
    const encodedCount = countEncodedChars(href);
    if (encodedCount >= 8) {
        add(6, 'warn', 'الرابط يحتوي على رموز مشفرة كثيرة (%xx) مما قد يصعب قراءته.');
    }

    // 14) بيانات دخول داخل الرابط
    if (parsed.username || parsed.password) {
        add(20, 'bad', 'الرابط يحتوي على بيانات مستخدم داخل العنوان نفسه، وهذا مؤشر خطر.');
    }

    // مؤشرات إضافية
    if (hostname.startsWith('xn--') || hostname.includes('.xn--')) {
        add(10, 'warn', 'النطاق يستخدم صيغة Punycode (xn--) وقد يُستعمل للتشابه مع مواقع أخرى.');
    }
    if (fullLower.includes('..') || fullLower.includes('//redirect') || fullLower.includes('%2f%2f')) {
        add(6, 'warn', 'الرابط يحتوي على نمط قد يُستخدم لإعادة التوجيه أو الإرباك.');
    }
    if (isTrustedExample && !foundWords.length && isHttps) {
        score = Math.max(0, score - 5);
        add(0, 'good', 'النطاق من نطاقات معروفة ولم تظهر مؤشرات تصيد واضحة.');
    }

    score = clamp(Math.round(score), 0, 100);

    let status, desc, risk, state, icon;
    if (score >= 60) {
        status = 'رابط عالي الخطورة';
        desc = 'تم رصد عدة مؤشرات مشبوهة. يُنصح بعدم فتح الرابط أو إدخال أي بيانات شخصية فيه.';
        risk = 'مرتفع';
        state = 'state-danger';
        icon = '!';
    } else if (score >= 25) {
        status = 'رابط مشبوه';
        desc = 'توجد مؤشرات تستدعي الحذر. تأكد من مصدر الرابط واسم النطاق قبل فتحه.';
        risk = 'متوسط';
        state = 'state-warn';
        icon = '!';
    } else {
        status = 'الرابط يبدو آمناً مبدئياً';
        desc = 'لم تظهر مؤشرات قوية على التصيد حسب الفحص الحالي. يُفضّل دائماً التأكد من مصدر الرابط.';
        risk = 'منخفض';
        state = 'state-safe';
        icon = '\u2713';
    }

    return {
        ok: true,
        state,
        icon,
        status,
        desc,
        risk,
        protocol,
        host: hostLabel || hostname || '-',
        score,
        flags,
        reasons,
        raw,
        normalized,
        parsed
    };
}

function renderReasons(reasons) {
    reasonsList.innerHTML = '';
    if (!reasons || reasons.length === 0) {
        const li = document.createElement('li');
        li.className = 'muted';
        li.textContent = 'لا توجد تفاصيل.';
        reasonsList.appendChild(li);
        return;
    }

    reasons.forEach(item => {
        const li = document.createElement('li');
        li.textContent = item.text;
        if (item.type === 'good') li.className = 'reason-good';
        if (item.type === 'bad') li.className = 'reason-bad';
        if (item.type === 'warn') li.className = 'reason-warn';
        reasonsList.appendChild(li);
    });
}

function buildReportText(result) {
    const lines = [];
    lines.push('SafeLink - تقرير فحص رابط');
    lines.push('--------------------------');
    lines.push('الرابط: ' + (result.raw || '-'));
    lines.push('النتيجة: ' + result.status);
    lines.push('مستوى الخطورة: ' + result.risk);
    lines.push('الدرجة: ' + result.score + '/100');
    lines.push('البروتوكول: ' + (result.protocol || '-'));
    lines.push('النطاق: ' + (result.host || '-'));
    lines.push('المؤشرات المكتشفة: ' + result.flags);
    lines.push('');
    lines.push('التفاصيل:');
    (result.reasons || []).forEach((r, i) => {
        lines.push((i + 1) + '- ' + r.text);
    });
    lines.push('');
    lines.push('ملاحظة: هذا التقرير تقديري ومبني على قواعد فحص مسبقة.');
    return lines.join('\n');
}

function renderResult(result) {
    resultBox.className = 'result-box ' + result.state;
    resultIcon.textContent = result.icon;
    resStatus.textContent = result.status;
    resDesc.textContent = result.desc;
    riskLevel.textContent = result.risk;
    protocolVal.textContent = result.protocol || '-';
    hostVal.textContent = result.host || '-';
    flagsVal.textContent = String(result.flags ?? '-');
    scoreText.textContent = result.score + ' / 100';
    riskBar.style.width = clamp(result.score, 0, 100) + '%';

    renderReasons(result.reasons);
    fillDetails(result.raw, result.normalized, result.parsed);

    lastReportText = buildReportText(result);
    copyReportBtn.disabled = false;
}

function setLoading() {
    resultBox.className = 'result-box state-loading';
    resultIcon.textContent = '...';
    resStatus.textContent = 'جاري فحص الرابط...';
    resDesc.textContent = 'يتم تحليل الرابط وتطبيق قواعد الفحص.';
    riskLevel.textContent = '-';
    protocolVal.textContent = '-';
    hostVal.textContent = '-';
    flagsVal.textContent = '-';
    scoreText.textContent = '0 / 100';
    riskBar.style.width = '20%';
    reasonsList.innerHTML = '<li class="muted">جارٍ التحليل...</li>';
    copyReportBtn.disabled = true;
    lastReportText = '';
}

function showInputError(message) {
    const result = {
        state: 'state-warn',
        icon: '?',
        status: 'تنبيه',
        desc: message,
        risk: '-',
        protocol: '-',
        host: '-',
        score: 0,
        flags: 0,
        reasons: [{ type: 'warn', text: 'أدخل رابطاً ثم اضغط "فحص الرابط".' }],
        raw: urlInput.value.trim(),
        normalized: '',
        parsed: null
    };
    renderResult(result);
    lastReportText = '';
    copyReportBtn.disabled = true;
    clearDetails();
    setDetail(dInput, urlInput.value.trim() || '-');
}

/* ---------- History ---------- */
function loadHistory() {
    try {
        const raw = localStorage.getItem(HISTORY_KEY);
        if (!raw) return [];
        const data = JSON.parse(raw);
        return Array.isArray(data) ? data : [];
    } catch (e) {
        return [];
    }
}

function saveHistory(items) {
    try {
        localStorage.setItem(HISTORY_KEY, JSON.stringify(items.slice(0, MAX_HISTORY)));
    } catch (e) {
        // تجاهل
    }
}

function addToHistory(result) {
    const items = loadHistory();
    const entry = {
        url: result.raw,
        host: result.host,
        status: result.status,
        risk: result.risk,
        score: result.score,
        state: result.state,
        time: formatTime(new Date())
    };

    if (items.length > 0 && items[0].url === entry.url && items[0].score === entry.score) {
        items[0].time = entry.time;
    } else {
        items.unshift(entry);
    }

    saveHistory(items);
    renderHistory();
    updateStats();
}

function escapeHtml(str) {
    return String(str)
        .replace(/&/g, '&amp;')
        .replace(/</g, '&lt;')
        .replace(/>/g, '&gt;')
        .replace(/"/g, '&quot;')
        .replace(/'/g, '&#039;');
}

function badgeClass(state) {
    if (state === 'state-safe') return 'badge-safe';
    if (state === 'state-danger') return 'badge-danger';
    return 'badge-warn';
}

function renderHistory() {
    const items = loadHistory();
    if (items.length === 0) {
        historyBody.innerHTML = '<tr class="empty-row"><td colspan="4">لا يوجد سجل بعد.</td></tr>';
        return;
    }

    historyBody.innerHTML = items.map(item => {
        const url = escapeHtml(item.url || '');
        const status = escapeHtml(item.status || '-');
        const risk = escapeHtml(item.risk || '-');
        const score = Number(item.score) || 0;
        const time = escapeHtml(item.time || '-');
        const bClass = badgeClass(item.state);
        return `
            <tr class="history-row" data-url="${url}">
                <td><span class="history-url" title="${url}">${url}</span></td>
                <td><span class="badge ${bClass}">${status}</span></td>
                <td><span class="history-score">${score}/100</span> <span class="muted">(${risk})</span></td>
                <td><span class="history-time">${time}</span></td>
            </tr>
        `;
    }).join('');
}

function updateStats() {
    const items = loadHistory();
    const total = items.length;
    const alerts = items.filter(i => i.state === 'state-warn' || i.state === 'state-danger').length;

    if (statRules) statRules.textContent = String(RULES_COUNT);
    if (statChecks) statChecks.textContent = String(total);
    if (statAlerts) statAlerts.textContent = String(alerts);
}

/* ---------- Actions ---------- */
function runSecurityCheck() {
    const raw = urlInput.value.trim();

    if (!raw) {
        showInputError('لم يتم إدخال رابط. اكتب الرابط أولاً ثم اضغط فحص.');
        urlInput.focus();
        return;
    }

    scanBtn.disabled = true;
    setLoading();

    window.setTimeout(() => {
        const result = analyzeUrl(raw);
        renderResult(result);
        if (result.ok) {
            addToHistory(result);
        } else {
            updateStats();
        }
        scanBtn.disabled = false;
    }, 650);
}

async function copyReport() {
    if (!lastReportText) return;

    try {
        await navigator.clipboard.writeText(lastReportText);
        copyReportBtn.textContent = 'تم النسخ';
        setTimeout(() => { copyReportBtn.textContent = 'نسخ التقرير'; }, 1400);
    } catch (e) {
        const ta = document.createElement('textarea');
        ta.value = lastReportText;
        ta.style.position = 'fixed';
        ta.style.opacity = '0';
        document.body.appendChild(ta);
        ta.select();
        try {
            document.execCommand('copy');
            copyReportBtn.textContent = 'تم النسخ';
            setTimeout(() => { copyReportBtn.textContent = 'نسخ التقرير'; }, 1400);
        } catch (err) {
            copyReportBtn.textContent = 'تعذر النسخ';
            setTimeout(() => { copyReportBtn.textContent = 'نسخ التقرير'; }, 1400);
        }
        document.body.removeChild(ta);
    }
}

function clearInput() {
    urlInput.value = '';
    urlInput.focus();
}

function clearHistory() {
    localStorage.removeItem(HISTORY_KEY);
    renderHistory();
    updateStats();
}

/* ---------- Events ---------- */
scanBtn.addEventListener('click', runSecurityCheck);

urlInput.addEventListener('keydown', (e) => {
    if (e.key === 'Enter') {
        runSecurityCheck();
    }
});

clearBtn.addEventListener('click', clearInput);
copyReportBtn.addEventListener('click', copyReport);
clearHistoryBtn.addEventListener('click', clearHistory);

exampleBtns.forEach(btn => {
    btn.addEventListener('click', () => {
        const url = btn.getAttribute('data-url') || '';
        urlInput.value = url;
        runSecurityCheck();
    });
});

historyBody.addEventListener('click', (e) => {
    const row = e.target.closest('tr[data-url]');
    if (!row) return;
    const url = row.getAttribute('data-url') || '';
    if (!url) return;
    urlInput.value = url;
    urlInput.focus();
});

// تهيئة
if (statRules) statRules.textContent = String(RULES_COUNT);
renderHistory();
updateStats();
clearDetails();
