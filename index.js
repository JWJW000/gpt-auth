const TOKEN_KEY_PATTERN = /(token|jwt|cookie|secret|csrf|credential|authorization)/i;

const statusBadge = document.getElementById("statusBadge");
const sessionInput = document.getElementById("sessionInput");
const inputStatus = document.getElementById("inputStatus");
const authOutput = document.getElementById("authOutput");
const copyStatus = document.getElementById("copyStatus");
const pasteButton = document.getElementById("pasteButton");
const clearButton = document.getElementById("clearButton");
const copyButton = document.getElementById("copyButton");
const downloadButton = document.getElementById("downloadButton");
const details = document.getElementById("details");
const nameValue = document.getElementById("nameValue");
const emailValue = document.getElementById("emailValue");
const planValue = document.getElementById("planValue");
const accountValue = document.getElementById("accountValue");

let currentAuthJson = "";
let parseTimer = 0;

function firstNonEmpty(...values) {
    for (const value of values) {
        if (typeof value === "string" && value.trim()) {
            return value.trim();
        }
    }

    return "";
}

function safeString(value) {
    return typeof value === "string" ? value : "";
}

function displayValue(value) {
    return typeof value === "string" && value.trim() ? value.trim() : "未返回";
}

function setBadge(type, text) {
    statusBadge.className = `badge badge-${type}`;
    statusBadge.textContent = text;
}

function setInputStatus(text, type = "") {
    inputStatus.className = `status-line ${type}`.trim();
    inputStatus.textContent = text;
}

function setCopyStatus(text, type = "") {
    copyStatus.className = `status-line ${type}`.trim();
    copyStatus.textContent = text;
}

function encodeBase64UrlJson(value) {
    const bytes = new TextEncoder().encode(JSON.stringify(value));
    let binary = "";

    for (const byte of bytes) {
        binary += String.fromCharCode(byte);
    }

    return btoa(binary)
        .replace(/\+/g, "-")
        .replace(/\//g, "_")
        .replace(/=+$/g, "");
}

function epochSecondsFromValue(value) {
    if (value === undefined || value === null || value === "") {
        return 0;
    }

    const numeric = Number(value);
    if (Number.isFinite(numeric)) {
        return Math.trunc(numeric > 1e11 ? numeric / 1000 : numeric);
    }

    const parsed = Date.parse(String(value));
    return Number.isFinite(parsed) ? Math.trunc(parsed / 1000) : 0;
}

function getAllowedAccountId(session) {
    const candidates = [
        session?.account?.id,
        session?.account_id,
        session?.accountId,
        session?.user?.id,
        session?.user_id,
        session?.userId
    ];

    for (const candidate of candidates) {
        if (typeof candidate === "string" && candidate.trim()) {
            return candidate.trim();
        }
    }

    return "";
}

function getAccessToken(session) {
    return firstNonEmpty(
        session?.accessToken,
        session?.access_token,
        session?.tokens?.accessToken,
        session?.tokens?.access_token
    );
}

function getIdToken(session) {
    return firstNonEmpty(
        session?.idToken,
        session?.id_token,
        session?.tokens?.idToken,
        session?.tokens?.id_token,
        session?.token?.idToken,
        session?.token?.id_token,
        session?.credentials?.id_token
    );
}

function getRefreshToken(session) {
    return firstNonEmpty(
        session?.refreshToken,
        session?.refresh_token,
        session?.tokens?.refreshToken,
        session?.tokens?.refresh_token,
        session?.credentials?.refresh_token
    );
}

function getUserId(session) {
    return firstNonEmpty(
        session?.user?.id,
        session?.user_id,
        session?.userId,
        session?.chatgptUserId,
        session?.providerSpecificData?.chatgptUserId,
        session?.providerSpecificData?.chatgpt_user_id
    );
}

function getPlanType(session) {
    return firstNonEmpty(
        session?.account?.planType,
        session?.account?.plan_type,
        session?.planType,
        session?.plan_type,
        session?.providerSpecificData?.chatgptPlanType,
        session?.providerSpecificData?.chatgpt_plan_type,
        session?.credentials?.plan_type
    );
}

function getExpiresAt(session) {
    return firstNonEmpty(
        session?.expires,
        session?.expiresAt,
        session?.expired,
        session?.expires_at
    );
}

function buildSyntheticIdToken(profile) {
    if (!profile.accountId) {
        return "";
    }

    const now = Math.trunc(Date.now() / 1000);
    const expires = epochSecondsFromValue(profile.expiresAt) || now + 90 * 24 * 60 * 60;
    const authInfo = {
        chatgpt_account_id: profile.accountId
    };

    if (profile.planType) {
        authInfo.chatgpt_plan_type = profile.planType;
    }

    if (profile.userId) {
        authInfo.chatgpt_user_id = profile.userId;
        authInfo.user_id = profile.userId;
    }

    const payload = {
        iat: now,
        exp: expires,
        "https://api.openai.com/auth": authInfo
    };

    if (profile.email) {
        payload.email = profile.email;
    }

    return `${encodeBase64UrlJson({ alg: "none", typ: "JWT", cpa_synthetic: true })}.${encodeBase64UrlJson(payload)}.synthetic`;
}

function buildIdToken(profile) {
    return firstNonEmpty(profile.idToken, buildSyntheticIdToken(profile));
}

function sanitizeSession(session) {
    if (!session || typeof session !== "object" || Array.isArray(session)) {
        return null;
    }

    for (const key of Object.keys(session)) {
        if (TOKEN_KEY_PATTERN.test(key)) {
            continue;
        }
    }

    const user = session.user && typeof session.user === "object" ? session.user : {};

    return {
        name: safeString(user.name),
        email: safeString(user.email),
        accountId: getAllowedAccountId(session),
        accessToken: getAccessToken(session),
        refreshToken: getRefreshToken(session),
        idToken: getIdToken(session),
        userId: getUserId(session),
        planType: getPlanType(session),
        expiresAt: getExpiresAt(session)
    };
}

function buildAuthJson(profile) {
    const finalIdToken = buildIdToken(profile);
    const payload = {
        auth_mode: "chatgpt",
        OPENAI_API_KEY: null,
        tokens: {
            id_token: displayValue(finalIdToken),
            access_token: displayValue(profile.accessToken),
            refresh_token: safeString(profile.refreshToken),
            account_id: displayValue(profile.accountId)
        },
        last_refresh: new Date().toISOString()
    };

    return JSON.stringify(payload, null, 2);
}

function renderProfile(profile) {
    details.hidden = false;
    nameValue.textContent = displayValue(profile.name);
    emailValue.textContent = displayValue(profile.email);
    planValue.textContent = displayValue(profile.planType);
    accountValue.textContent = displayValue(profile.accountId);
}

function parseSessionInput() {
    const raw = sessionInput.value.trim();
    setCopyStatus("");

    if (!raw) {
        currentAuthJson = "";
        authOutput.textContent = "等待生成...";
        details.hidden = true;
        setBadge("idle", "等待输入");
        setInputStatus("粘贴 session JSON 后会自动生成 auth.json。");
        return;
    }

    let session;
    try {
        session = JSON.parse(raw);
    } catch (error) {
        currentAuthJson = "";
        setBadge("error", "JSON 无效");
        setInputStatus(error instanceof Error ? error.message : "无法解析 JSON。", "error");
        return;
    }

    const profile = sanitizeSession(session);
    if (!profile) {
        currentAuthJson = "";
        setBadge("error", "格式不支持");
        setInputStatus("没有识别到可用的 session 对象。", "error");
        return;
    }

    currentAuthJson = buildAuthJson(profile);
    authOutput.textContent = currentAuthJson;
    renderProfile(profile);
    setBadge("ok", "已生成");
    setInputStatus("已在本地生成 auth.json。", "ok");
}

function scheduleParse() {
    window.clearTimeout(parseTimer);
    parseTimer = window.setTimeout(parseSessionInput, 250);
}

async function pasteFromClipboard() {
    try {
        sessionInput.value = await navigator.clipboard.readText();
        parseSessionInput();
    } catch {
        setInputStatus("浏览器未允许读取剪贴板，请手动粘贴。", "error");
    }
}

async function copyAuthJson() {
    if (!currentAuthJson) {
        parseSessionInput();
    }

    if (!currentAuthJson) {
        setCopyStatus("还没有可复制的 auth.json。", "error");
        return;
    }

    try {
        await navigator.clipboard.writeText(currentAuthJson);
        setCopyStatus("已复制 auth.json。", "ok");
    } catch {
        setCopyStatus("复制失败，请手动选中输出内容复制。", "error");
    }
}

function downloadAuthJson() {
    if (!currentAuthJson) {
        parseSessionInput();
    }

    if (!currentAuthJson) {
        setCopyStatus("还没有可下载的 auth.json。", "error");
        return;
    }

    const blob = new Blob([currentAuthJson], { type: "application/json" });
    const url = URL.createObjectURL(blob);
    const link = document.createElement("a");
    link.href = url;
    link.download = "auth.json";
    link.click();
    URL.revokeObjectURL(url);
    setCopyStatus("已生成下载文件。", "ok");
}

function clearInput() {
    sessionInput.value = "";
    parseSessionInput();
    sessionInput.focus();
}

sessionInput.addEventListener("input", scheduleParse);
pasteButton.addEventListener("click", pasteFromClipboard);
clearButton.addEventListener("click", clearInput);
copyButton.addEventListener("click", copyAuthJson);
downloadButton.addEventListener("click", downloadAuthJson);
parseSessionInput();
