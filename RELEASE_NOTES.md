## LimboAuth 1.2.0

- Dialog (GUI) login, register and 2FA for Minecraft 1.21.6+; chat commands stay for older clients
- MiniMessage messages with hex colors and sprite icons (sprites need 1.21.9+, older clients see a symbol)
- Password recovery by e-mail (`/forgot`, `/reset`, `/email`) with SMTP settings and editable HTML templates in `plugins/limboauth/mail/`
- Premium players skip the login screen by default (`online-mode-need-auth: false`)
- Fixes: BCrypt byte-length check, HTTP timeouts, command parsing, task cleanup

Requires Java 25. Delete the old `config.yml` to get the new defaults.
Support: https://discord.syxlorpvp.club
