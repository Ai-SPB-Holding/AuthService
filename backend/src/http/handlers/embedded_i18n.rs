//! Embedded login page i18n (en, ru, th, ar, zh).

use serde_json::{json, Value};

pub const LOCALES: &[&str] = &["en", "ru", "th", "ar", "zh"];

pub fn locale_dir(locale: &str) -> &'static str {
    if locale == "ar" {
        "rtl"
    } else {
        "ltr"
    }
}

pub fn normalize_locale(raw: &str) -> &'static str {
    match raw.trim().to_lowercase().as_str() {
        "ru" | "ru-ru" => "ru",
        "th" | "th-th" => "th",
        "ar" | "ar-sa" | "ar-ae" => "ar",
        "zh" | "zh-cn" | "zh-hans" => "zh",
        _ => "en",
    }
}

/// Read optional `locale` / `show_locale_switcher` from client `embedded_ui_theme` JSON.
pub fn theme_locale_prefs(theme: Option<&Value>) -> (Option<String>, Option<bool>) {
    let Some(obj) = theme.and_then(|v| v.as_object()) else {
        return (None, None);
    };
    let locale = obj
        .get("locale")
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(String::from);
    let show = obj.get("show_locale_switcher").and_then(|v| v.as_bool());
    (locale, show)
}

pub fn resolve_embedded_locale(
    query_lang: Option<&str>,
    theme: Option<&Value>,
    default_locale: &str,
    default_show_switcher: bool,
) -> (String, bool, String) {
    let (theme_locale, theme_show) = theme_locale_prefs(theme);
    let show = theme_show.unwrap_or(default_show_switcher);

    let locale = if show {
        if let Some(q) = query_lang.map(str::trim).filter(|s| !s.is_empty()) {
            normalize_locale(q).to_string()
        } else if let Some(tl) = theme_locale {
            normalize_locale(&tl).to_string()
        } else {
            normalize_locale(default_locale).to_string()
        }
    } else if let Some(tl) = theme_locale {
        normalize_locale(&tl).to_string()
    } else {
        normalize_locale(default_locale).to_string()
    };

    if !show {
        // When switcher hidden, ignore query override.
        let _ = query_lang;
    }

    let dir = locale_dir(&locale).to_string();
    (locale, show, dir)
}

fn msg(locale: &str, key: &str) -> &'static str {
    match (normalize_locale(locale), key) {
        ("en", "checkingSession") => "Checking session…",
        ("en", "cookiesRequired") => "Cookies required",
        ("en", "cookiesBlocked") => "Your browser blocked cookies for embedded sign-in.",
        ("en", "cookiesHint") => "Click below to allow cookies (Safari / strict tracking prevention), or open sign-in in a new tab.",
        ("en", "allowCookies") => "Allow cookies",
        ("en", "openNewTab") => "Open sign-in in a new tab",
        ("en", "account") => "Account",
        ("en", "subtitle") => "Sign in or create an account",
        ("en", "signIn") => "Sign in",
        ("en", "register") => "Register",
        ("en", "email") => "Email",
        ("en", "password") => "Password",
        ("en", "continue") => "Continue",
        ("en", "authenticatorCode") => "Authenticator code",
        ("en", "verify") => "Verify",
        ("en", "createAccount") => "Create account",
        ("en", "passwordHint") => "Minimum 10 characters. We will email a 6-digit code.",
        ("en", "verifyHint") => "Enter the code sent to your email.",
        ("en", "verificationCode") => "Verification code",
        ("en", "verifySignIn") => "Verify & sign in",
        ("en", "resendCode") => "Resend code",
        ("en", "loginCteTitle") => "2FA is required. We sent a 6-digit code to your email. Enter it to set up the Authenticator.",
        ("en", "emailCode") => "Email code",
        ("en", "totpRegTitle") => "Authenticator is required for this client. Scan the QR or use the secret, then enter a 6-digit code.",
        ("en", "completeRegistration") => "Complete registration",
        ("en", "language") => "Language",
        ("en", "signedInClose") => "Signed in. You can close this window.",
        ("en", "signedIn") => "Signed in.",
        ("en", "accountVerified") => "Account verified. You are signed in.",
        ("en", "registeredSignedIn") => "Registered and signed in.",
        ("en", "pageTitle") => "Sign in — Auth Service",
        ("en", "corporateAuth") => "Corporate sign-in",
        ("en", "footerNote") => "Secure sign-in via Auth Service",
        ("en", "signingIn") => "Signing in…",
        ("en", "checking") => "Verifying…",
        ("en", "back") => "Back",
        ("en", "mfaTitle") => "Two-factor authentication",
        ("en", "mfaHint") => "Enter the 6-digit code from your authenticator app.",
        ("en", "code") => "Code",
        ("en", "enrollLead") => "Set up Authenticator to continue",
        ("en", "mfaLead") => "Confirm with your authenticator code",
        ("en", "secretLabel") => "Secret (base32)",
        ("en", "openAuthenticator") => "Open authenticator app",
        ("en", "unexpectedResponse") => "Unexpected login response.",
        ("en", "missingReturnTo") => "Missing return_to parameter.",
        ("en", "networkError") => "Network error",

        ("ru", "checkingSession") => "Проверка сессии…",
        ("ru", "cookiesRequired") => "Нужны cookies",
        ("ru", "cookiesBlocked") => "Браузер заблокировал cookies для встроенного входа.",
        ("ru", "cookiesHint") => "Нажмите ниже, чтобы разрешить cookies, или откройте вход в новой вкладке.",
        ("ru", "allowCookies") => "Разрешить cookies",
        ("ru", "openNewTab") => "Открыть вход в новой вкладке",
        ("ru", "account") => "Аккаунт",
        ("ru", "subtitle") => "Войдите или создайте аккаунт",
        ("ru", "signIn") => "Войти",
        ("ru", "register") => "Регистрация",
        ("ru", "email") => "Email",
        ("ru", "password") => "Пароль",
        ("ru", "continue") => "Продолжить",
        ("ru", "authenticatorCode") => "Код аутентификатора",
        ("ru", "verify") => "Подтвердить",
        ("ru", "createAccount") => "Создать аккаунт",
        ("ru", "passwordHint") => "Минимум 10 символов. Мы отправим 6-значный код на email.",
        ("ru", "verifyHint") => "Введите код, отправленный на ваш email.",
        ("ru", "verificationCode") => "Код подтверждения",
        ("ru", "verifySignIn") => "Подтвердить и войти",
        ("ru", "resendCode") => "Отправить код снова",
        ("ru", "loginCteTitle") => "Нужна 2FA. Мы отправили 6-значный код на email для настройки Authenticator.",
        ("ru", "emailCode") => "Код из email",
        ("ru", "totpRegTitle") => "Для этого клиента нужен Authenticator. Отсканируйте QR или введите секрет, затем 6-значный код.",
        ("ru", "completeRegistration") => "Завершить регистрацию",
        ("ru", "language") => "Язык",
        ("ru", "signedInClose") => "Вы вошли. Можно закрыть окно.",
        ("ru", "signedIn") => "Вы вошли.",
        ("ru", "accountVerified") => "Аккаунт подтверждён. Вы вошли.",
        ("ru", "registeredSignedIn") => "Регистрация завершена. Вы вошли.",
        ("ru", "pageTitle") => "Вход — Auth Service",
        ("ru", "corporateAuth") => "Корпоративная авторизация",
        ("ru", "footerNote") => "Защищённый вход через Auth Service",
        ("ru", "signingIn") => "Вход…",
        ("ru", "checking") => "Проверка…",
        ("ru", "back") => "Назад",
        ("ru", "mfaTitle") => "Двухфакторная аутентификация",
        ("ru", "mfaHint") => "Введите 6-значный код из приложения-аутентификатора.",
        ("ru", "code") => "Код",
        ("ru", "enrollLead") => "Настройте Authenticator, чтобы продолжить",
        ("ru", "mfaLead") => "Подтвердите вход кодом из приложения-аутентификатора",
        ("ru", "secretLabel") => "Секрет (base32)",
        ("ru", "openAuthenticator") => "Открыть приложение-аутентификатор",
        ("ru", "unexpectedResponse") => "Неожиданный ответ сервера.",
        ("ru", "missingReturnTo") => "Отсутствует параметр return_to.",
        ("ru", "networkError") => "Ошибка сети",

        ("th", "checkingSession") => "กำลังตรวจสอบเซสชัน…",
        ("th", "cookiesRequired") => "ต้องใช้คุกกี้",
        ("th", "cookiesBlocked") => "เบราว์เซอร์บล็อกคุกกี้สำหรับการเข้าสู่ระบบแบบฝัง",
        ("th", "cookiesHint") => "คลิกด้านล่างเพื่ออนุญาตคุกกี้ หรือเปิดการเข้าสู่ระบบในแท็บใหม่",
        ("th", "allowCookies") => "อนุญาตคุกกี้",
        ("th", "openNewTab") => "เปิดการเข้าสู่ระบบในแท็บใหม่",
        ("th", "account") => "บัญชี",
        ("th", "subtitle") => "เข้าสู่ระบบหรือสร้างบัญชี",
        ("th", "signIn") => "เข้าสู่ระบบ",
        ("th", "register") => "ลงทะเบียน",
        ("th", "email") => "อีเมล",
        ("th", "password") => "รหัสผ่าน",
        ("th", "continue") => "ดำเนินการต่อ",
        ("th", "authenticatorCode") => "รหัส Authenticator",
        ("th", "verify") => "ยืนยัน",
        ("th", "createAccount") => "สร้างบัญชี",
        ("th", "passwordHint") => "อย่างน้อย 10 ตัวอักษร เราจะส่งรหัส 6 หลักทางอีเมล",
        ("th", "verifyHint") => "กรอกรหัสที่ส่งไปยังอีเมลของคุณ",
        ("th", "verificationCode") => "รหัสยืนยัน",
        ("th", "verifySignIn") => "ยืนยันและเข้าสู่ระบบ",
        ("th", "resendCode") => "ส่งรหัสอีกครั้ง",
        ("th", "loginCteTitle") => "ต้องใช้ 2FA เราได้ส่งรหัส 6 หลักไปยังอีเมลของคุณ",
        ("th", "emailCode") => "รหัสอีเมล",
        ("th", "totpRegTitle") => "ไคลเอนต์นี้ต้องใช้ Authenticator สแกน QR หรือใช้ secret แล้วกรอกรหัส 6 หลัก",
        ("th", "completeRegistration") => "ลงทะเบียนให้เสร็จ",
        ("th", "language") => "ภาษา",
        ("th", "signedInClose") => "เข้าสู่ระบบแล้ว คุณสามารถปิดหน้าต่างนี้ได้",
        ("th", "signedIn") => "เข้าสู่ระบบแล้ว",
        ("th", "accountVerified") => "ยืนยันบัญชีแล้ว คุณเข้าสู่ระบบแล้ว",
        ("th", "registeredSignedIn") => "ลงทะเบียนและเข้าสู่ระบบแล้ว",
        ("th", "pageTitle") => "เข้าสู่ระบบ — Auth Service",
        ("th", "corporateAuth") => "การเข้าสู่ระบบองค์กร",
        ("th", "footerNote") => "เข้าสู่ระบบอย่างปลอดภัยผ่าน Auth Service",
        ("th", "signingIn") => "กำลังเข้าสู่ระบบ…",
        ("th", "checking") => "กำลังตรวจสอบ…",
        ("th", "back") => "กลับ",
        ("th", "mfaTitle") => "การยืนยันตัวตนสองขั้นตอน",
        ("th", "mfaHint") => "กรอกรหัส 6 หลักจากแอป Authenticator",
        ("th", "code") => "รหัส",
        ("th", "enrollLead") => "ตั้งค่า Authenticator เพื่อดำเนินการต่อ",
        ("th", "mfaLead") => "ยืนยันด้วยรหัสจากแอป Authenticator",
        ("th", "secretLabel") => "รหัสลับ (base32)",
        ("th", "openAuthenticator") => "เปิดแอป Authenticator",
        ("th", "unexpectedResponse") => "การตอบกลับจากเซิร์ฟเวอร์ไม่ถูกต้อง",
        ("th", "missingReturnTo") => "ไม่มีพารามิเตอร์ return_to",
        ("th", "networkError") => "ข้อผิดพลาดเครือข่าย",

        ("ar", "checkingSession") => "جارٍ التحقق من الجلسة…",
        ("ar", "cookiesRequired") => "يلزم تفعيل ملفات تعريف الارتباط",
        ("ar", "cookiesBlocked") => "حظر المتصفح ملفات تعريف الارتباط لتسجيل الدخول المضمن.",
        ("ar", "cookiesHint") => "انقر أدناه للسماح بملفات تعريف الارتباط أو افتح تسجيل الدخول في علامة تبويب جديدة.",
        ("ar", "allowCookies") => "السماح بملفات تعريف الارتباط",
        ("ar", "openNewTab") => "فتح تسجيل الدخول في علامة تبويب جديدة",
        ("ar", "account") => "الحساب",
        ("ar", "subtitle") => "سجّل الدخول أو أنشئ حسابًا",
        ("ar", "signIn") => "تسجيل الدخول",
        ("ar", "register") => "التسجيل",
        ("ar", "email") => "البريد الإلكتروني",
        ("ar", "password") => "كلمة المرور",
        ("ar", "continue") => "متابعة",
        ("ar", "authenticatorCode") => "رمز المصادقة",
        ("ar", "verify") => "تحقق",
        ("ar", "createAccount") => "إنشاء حساب",
        ("ar", "passwordHint") => "10 أحرف على الأقل. سنرسل رمزًا من 6 أرقام إلى بريدك.",
        ("ar", "verifyHint") => "أدخل الرمز المرسل إلى بريدك الإلكتروني.",
        ("ar", "verificationCode") => "رمز التحقق",
        ("ar", "verifySignIn") => "تحقق وسجّل الدخول",
        ("ar", "resendCode") => "إعادة إرسال الرمز",
        ("ar", "loginCteTitle") => "يلزم 2FA. أرسلنا رمزًا من 6 أرقام إلى بريدك لإعداد المصادقة.",
        ("ar", "emailCode") => "رمز البريد",
        ("ar", "totpRegTitle") => "يلزم Authenticator لهذا العميل. امسح QR أو استخدم السر ثم أدخل رمزًا من 6 أرقام.",
        ("ar", "completeRegistration") => "إكمال التسجيل",
        ("ar", "language") => "اللغة",
        ("ar", "signedInClose") => "تم تسجيل الدخول. يمكنك إغلاق هذه النافذة.",
        ("ar", "signedIn") => "تم تسجيل الدخول.",
        ("ar", "accountVerified") => "تم التحقق من الحساب. تم تسجيل الدخول.",
        ("ar", "registeredSignedIn") => "تم التسجيل وتسجيل الدخول.",
        ("ar", "pageTitle") => "تسجيل الدخول — Auth Service",
        ("ar", "corporateAuth") => "تسجيل دخول المؤسسة",
        ("ar", "footerNote") => "تسجيل دخول آمن عبر Auth Service",
        ("ar", "signingIn") => "جارٍ تسجيل الدخول…",
        ("ar", "checking") => "جارٍ التحقق…",
        ("ar", "back") => "رجوع",
        ("ar", "mfaTitle") => "المصادقة الثنائية",
        ("ar", "mfaHint") => "أدخل الرمز المكون من 6 أرقام من تطبيق المصادقة.",
        ("ar", "code") => "الرمز",
        ("ar", "enrollLead") => "أعدّ المصادقة للمتابعة",
        ("ar", "mfaLead") => "أكد باستخدام رمز تطبيق المصادقة",
        ("ar", "secretLabel") => "السر (base32)",
        ("ar", "openAuthenticator") => "فتح تطبيق المصادقة",
        ("ar", "unexpectedResponse") => "استجابة غير متوقعة من الخادم.",
        ("ar", "missingReturnTo") => "معلمة return_to مفقودة.",
        ("ar", "networkError") => "خطأ في الشبكة",

        ("zh", "checkingSession") => "正在检查会话…",
        ("zh", "cookiesRequired") => "需要 Cookie",
        ("zh", "cookiesBlocked") => "浏览器阻止了嵌入式登录所需的 Cookie。",
        ("zh", "cookiesHint") => "点击下方允许 Cookie，或在新标签页中打开登录。",
        ("zh", "allowCookies") => "允许 Cookie",
        ("zh", "openNewTab") => "在新标签页中打开登录",
        ("zh", "account") => "账户",
        ("zh", "subtitle") => "登录或创建账户",
        ("zh", "signIn") => "登录",
        ("zh", "register") => "注册",
        ("zh", "email") => "邮箱",
        ("zh", "password") => "密码",
        ("zh", "continue") => "继续",
        ("zh", "authenticatorCode") => "验证器代码",
        ("zh", "verify") => "验证",
        ("zh", "createAccount") => "创建账户",
        ("zh", "passwordHint") => "至少 10 个字符。我们将发送 6 位验证码到您的邮箱。",
        ("zh", "verifyHint") => "输入发送到您邮箱的验证码。",
        ("zh", "verificationCode") => "验证码",
        ("zh", "verifySignIn") => "验证并登录",
        ("zh", "resendCode") => "重新发送验证码",
        ("zh", "loginCteTitle") => "需要 2FA。我们已向您的邮箱发送 6 位验证码以设置验证器。",
        ("zh", "emailCode") => "邮箱验证码",
        ("zh", "totpRegTitle") => "此客户端需要验证器。扫描二维码或使用密钥，然后输入 6 位代码。",
        ("zh", "completeRegistration") => "完成注册",
        ("zh", "language") => "语言",
        ("zh", "signedInClose") => "已登录。您可以关闭此窗口。",
        ("zh", "signedIn") => "已登录。",
        ("zh", "accountVerified") => "账户已验证。您已登录。",
        ("zh", "registeredSignedIn") => "已注册并登录。",
        ("zh", "pageTitle") => "登录 — Auth Service",
        ("zh", "corporateAuth") => "企业登录",
        ("zh", "footerNote") => "通过 Auth Service 安全登录",
        ("zh", "signingIn") => "正在登录…",
        ("zh", "checking") => "正在验证…",
        ("zh", "back") => "返回",
        ("zh", "mfaTitle") => "双因素认证",
        ("zh", "mfaHint") => "请输入验证器应用中的 6 位代码。",
        ("zh", "code") => "代码",
        ("zh", "enrollLead") => "设置验证器以继续",
        ("zh", "mfaLead") => "使用验证器代码确认登录",
        ("zh", "secretLabel") => "密钥 (base32)",
        ("zh", "openAuthenticator") => "打开验证器应用",
        ("zh", "unexpectedResponse") => "意外的服务器响应。",
        ("zh", "missingReturnTo") => "缺少 return_to 参数。",
        ("zh", "networkError") => "网络错误",

        _ => "",
    }
}

const MESSAGE_KEYS: &[&str] = &[
    "checkingSession",
    "cookiesRequired",
    "cookiesBlocked",
    "cookiesHint",
    "allowCookies",
    "openNewTab",
    "account",
    "subtitle",
    "signIn",
    "register",
    "email",
    "password",
    "continue",
    "authenticatorCode",
    "verify",
    "createAccount",
    "passwordHint",
    "verifyHint",
    "verificationCode",
    "verifySignIn",
    "resendCode",
    "loginCteTitle",
    "emailCode",
    "totpRegTitle",
    "completeRegistration",
    "language",
    "signedInClose",
    "signedIn",
    "accountVerified",
    "registeredSignedIn",
    "pageTitle",
    "corporateAuth",
    "footerNote",
    "signingIn",
    "checking",
    "back",
    "mfaTitle",
    "mfaHint",
    "code",
    "enrollLead",
    "mfaLead",
    "secretLabel",
    "openAuthenticator",
    "unexpectedResponse",
    "missingReturnTo",
    "networkError",
];

pub fn messages_for_locale(locale: &str) -> Value {
    let loc = normalize_locale(locale);
    let mut map = serde_json::Map::new();
    for key in MESSAGE_KEYS {
        map.insert(
            (*key).to_string(),
            Value::String(msg(loc, key).to_string()),
        );
    }
    Value::Object(map)
}

pub fn all_messages() -> Value {
    let mut out = serde_json::Map::new();
    for loc in LOCALES {
        out.insert((*loc).to_string(), messages_for_locale(loc));
    }
    Value::Object(out)
}

pub fn locale_labels() -> Value {
    json!({
        "en": "English",
        "ru": "Русский",
        "th": "ไทย",
        "ar": "العربية",
        "zh": "中文"
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn resolve_prefers_theme_when_switcher_off() {
        let theme = json!({"locale": "ru", "show_locale_switcher": false});
        let (loc, show, dir) = resolve_embedded_locale(Some("th"), Some(&theme), "en", true);
        assert_eq!(loc, "ru");
        assert!(!show);
        assert_eq!(dir, "ltr");
    }
}
