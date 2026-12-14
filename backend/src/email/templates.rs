/// HTML for transactional Auth Service emails (Exmail builds plain text from HTML).
pub fn email_confirmation_html(code: &str, ttl_minutes: u64) -> String {
    let code_display = format_code_display(code);
    let code_escaped = html_escape(&code_display);
    let ttl = ttl_minutes.max(1);

    format!(
        r#"<!DOCTYPE html>
<html lang="ru">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <meta name="color-scheme" content="light" />
  <meta name="supported-color-schemes" content="light" />
  <title>Подтверждение email — Auth Service</title>
</head>
<body style="margin:0;padding:0;background-color:#eef2ff;font-family:Inter,ui-sans-serif,system-ui,-apple-system,'Segoe UI',Roboto,Arial,sans-serif;-webkit-font-smoothing:antialiased;">
  <table role="presentation" width="100%" cellpadding="0" cellspacing="0" style="background:linear-gradient(165deg,#eef2ff 0%,#f8fafc 55%);min-height:100vh;">
    <tr>
      <td align="center" style="padding:40px 16px;">
        <table role="presentation" width="100%" cellpadding="0" cellspacing="0" style="max-width:520px;background:#ffffff;border:1px solid #e2e8f0;border-radius:16px;box-shadow:0 4px 6px -1px rgb(15 23 42 / 0.06),0 20px 40px -12px rgb(79 70 229 / 0.14);">
          <tr>
            <td style="padding:36px 32px 28px;text-align:center;">
              <table role="presentation" cellpadding="0" cellspacing="0" align="center" style="margin:0 auto 16px;">
                <tr>
                  <td style="width:56px;height:56px;border-radius:14px;background:#eef2ff;text-align:center;vertical-align:middle;">
                    <img src="data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 24 24' fill='none' stroke='%234f46e5' stroke-width='1.75' stroke-linecap='round' stroke-linejoin='round'%3E%3Cpath d='M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z'/%3E%3Cpath d='M9 12l2 2 4-4'/%3E%3C/svg%3E" width="28" height="28" alt="" style="display:block;margin:14px auto;" />
                  </td>
                </tr>
              </table>
              <p style="margin:0 0 6px;font-size:13px;font-weight:600;letter-spacing:0.06em;text-transform:uppercase;color:#4f46e5;">Auth Service</p>
              <h1 style="margin:0 0 10px;font-size:24px;font-weight:700;letter-spacing:-0.03em;color:#1e293b;line-height:1.25;">Подтверждение email</h1>
              <p style="margin:0;font-size:15px;line-height:1.55;color:#64748b;">Введите код ниже, чтобы подтвердить адрес почты и продолжить регистрацию или вход.</p>
            </td>
          </tr>
          <tr>
            <td style="padding:0 32px 28px;">
              <table role="presentation" width="100%" cellpadding="0" cellspacing="0" style="background:#f8fafc;border:1px solid #e2e8f0;border-radius:12px;">
                <tr>
                  <td style="padding:22px 20px;text-align:center;">
                    <p style="margin:0 0 10px;font-size:12px;font-weight:600;letter-spacing:0.04em;text-transform:uppercase;color:#64748b;">Ваш код</p>
                    <p style="margin:0;font-size:32px;font-weight:700;letter-spacing:0.28em;color:#4f46e5;font-variant-numeric:tabular-nums;">{code_escaped}</p>
                  </td>
                </tr>
              </table>
            </td>
          </tr>
          <tr>
            <td style="padding:0 32px 32px;">
              <p style="margin:0 0 12px;font-size:14px;line-height:1.5;color:#475569;text-align:center;">
                Код действует <strong style="color:#334155;">{ttl} {ttl_label}</strong>.
              </p>
              <p style="margin:0;font-size:13px;line-height:1.5;color:#94a3b8;text-align:center;">
                Если вы не запрашивали это письмо, просто проигнорируйте его — аккаунт останется без изменений.
              </p>
            </td>
          </tr>
          <tr>
            <td style="padding:18px 32px 28px;border-top:1px solid #e2e8f0;text-align:center;">
              <p style="margin:0;font-size:12px;line-height:1.5;color:#94a3b8;">
                Корпоративная авторизация · <span style="color:#64748b;">Auth Service</span>
              </p>
            </td>
          </tr>
        </table>
      </td>
    </tr>
  </table>
</body>
</html>"#,
        ttl_label = minutes_label_ru(ttl),
    )
}

fn format_code_display(code: &str) -> String {
    let digits: String = code.chars().filter(|c| c.is_ascii_digit()).collect();
    if digits.len() == 6 {
        format!("{} {}", &digits[..3], &digits[3..])
    } else {
        code.to_string()
    }
}

fn minutes_label_ru(n: u64) -> &'static str {
    let n = (n % 100) as u32;
    let n1 = n % 10;
    if (11..=14).contains(&n) {
        "минут"
    } else if n1 == 1 {
        "минуту"
    } else if (2..=4).contains(&n1) {
        "минуты"
    } else {
        "минут"
    }
}

fn html_escape(s: &str) -> String {
    s.chars()
        .map(|c| match c {
            '&' => "&amp;".into(),
            '<' => "&lt;".into(),
            '>' => "&gt;".into(),
            '"' => "&quot;".into(),
            '\'' => "&#39;".into(),
            _ => c.to_string(),
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn confirmation_html_contains_code_and_brand() {
        let html = email_confirmation_html("123456", 5);
        assert!(html.contains("123 456"));
        assert!(html.contains("Auth Service"));
        assert!(html.contains("5 минут"));
    }

    #[test]
    fn minutes_label_ru_one_and_five() {
        assert_eq!(minutes_label_ru(1), "минуту");
        assert_eq!(minutes_label_ru(5), "минут");
        assert_eq!(minutes_label_ru(22), "минуты");
    }
}
