//! ANSI colors for terminal output. Off when NO_COLOR is set, with --no-color, or when not writing to a terminal.

use qunoq_engine::Severity;

#[derive(Clone, Copy)]
pub struct Style {
    pub on: bool,
}

impl Style {
    pub fn detect(no_color: bool, is_tty: bool) -> Self {
        let env_off = std::env::var_os("NO_COLOR")
            .map(|v| !v.is_empty())
            .unwrap_or(false);
        let forced = std::env::var_os("CLICOLOR_FORCE")
            .map(|v| v != "0")
            .unwrap_or(false);
        Self {
            on: !no_color && !env_off && (is_tty || forced),
        }
    }
    fn paint(&self, code: &str, s: &str) -> String {
        if self.on {
            format!("\x1b[{code}m{s}\x1b[0m")
        } else {
            s.to_string()
        }
    }
    pub fn bold(&self, s: &str) -> String {
        self.paint("1", s)
    }
    pub fn dim(&self, s: &str) -> String {
        self.paint("2", s)
    }
    pub fn red(&self, s: &str) -> String {
        self.paint("31", s)
    }
    pub fn green(&self, s: &str) -> String {
        self.paint("32", s)
    }
    pub fn cyan(&self, s: &str) -> String {
        self.paint("36", s)
    }

    /// Fixed-width severity label.
    pub fn severity(&self, s: Severity) -> String {
        let label = format!("{:<8}", s.as_str().to_ascii_uppercase());
        match s {
            Severity::Critical => self.paint("1;35", &label),
            Severity::High => self.paint("1;31", &label),
            Severity::Medium => self.paint("33", &label),
            _ => self.paint("2", &label),
        }
    }

    pub fn probe_severity(&self, s: qunoq_probe::Severity) -> String {
        let label = format!("{:<8}", s.as_str().to_ascii_uppercase());
        match s {
            qunoq_probe::Severity::High => self.paint("1;31", &label),
            qunoq_probe::Severity::Medium => self.paint("33", &label),
            _ => self.paint("2", &label),
        }
    }

    /// Grade letter on a colored background.
    pub fn grade(&self, g: &str) -> String {
        let code = match g {
            "A" => "1;30;42",
            "B" => "1;30;46",
            "C" => "1;30;43",
            "D" => "1;37;41",
            _ => "1;37;45",
        };
        self.paint(code, &format!(" {g} "))
    }
}
