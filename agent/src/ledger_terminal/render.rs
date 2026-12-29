//! Drawing a [`LedgerScreen`] into any rectangle of any terminal.
//!
//! Text from requests arrives already escaped by the view model. What the user
//! typed into the search is escaped here.

use ratatui::{
    Frame,
    buffer::Buffer,
    layout::{Position, Rect},
    style::{Color, Modifier, Style},
    text::{Line, Span},
};

use super::{
    screen::{Asking, LedgerScreen, cover_key_label},
    text::{fit, pad, width, wrap},
};
use crate::ledger_view::{
    ANY_OUTCOME, ANY_SERVICE, CANCEL_LABEL, Contents, Control, DELETE_HELP, DELETE_LABEL, Decision,
    Empty, Field, Host, LOCK_LABEL, LOCKED_LABEL, LedgerView, NO_MATCHES, Outcome, OutcomeFilter,
    Receipt, SEARCH_LABEL, SERVICES_TITLE, Section, Service, THIS_MAC, TITLE, days_label,
};
use oshioki_protocol::escape_for_terminal;

/// Columns needed to show the list and the details side by side.
pub const WIDE: u16 = 80;
/// Below this the Ledger shows only that it needs more room.
pub const SMALLEST: (u16, u16) = (24, 8);

const LABEL_COLUMNS: usize = 16;
const LOCK_KEY: &str = "Ctrl-L";
/// Prose is hard to read across a very wide terminal.
const PROSE_COLUMNS: usize = 72;

/// Styles, without colour when the user asked for none. Every state is also
/// said in words or with a mark, so nothing depends on colour.
#[derive(Clone, Copy)]
pub struct Theme {
    color: bool,
}

impl Theme {
    /// Follows <https://no-color.org>.
    pub fn from_env() -> Self {
        Self::new(std::env::var_os("NO_COLOR").is_none_or(|value| value.is_empty()))
    }

    pub fn new(color: bool) -> Self {
        Self { color }
    }

    fn colored(self, color: Color) -> Style {
        if self.color {
            Style::new().fg(color)
        } else {
            Style::new()
        }
    }

    fn strong() -> Style {
        Style::new().add_modifier(Modifier::BOLD)
    }

    fn muted() -> Style {
        Style::new().add_modifier(Modifier::DIM)
    }

    fn accent(self) -> Style {
        self.colored(Color::Red).add_modifier(Modifier::BOLD)
    }

    fn caution(self) -> Style {
        self.colored(Color::Yellow)
    }

    fn selected() -> Style {
        Style::new().add_modifier(Modifier::REVERSED)
    }

    fn outcome(self, outcome: Outcome) -> Style {
        match outcome {
            // The Mac window's tones.
            Outcome::Signed(Decision::Deny) | Outcome::AutoDenied => self.accent(),
            Outcome::Signed(_) => self.colored(Color::Green).add_modifier(Modifier::BOLD),
            Outcome::Expired => self.caution(),
            Outcome::Dismissed | Outcome::NoDecision => Style::new(),
        }
    }
}

/// Finished lines for one pane, and which of them hold the selection.
#[derive(Default)]
struct Pane {
    lines: Vec<Line<'static>>,
    selected: Option<(usize, usize)>,
}

impl Pane {
    fn push(&mut self, text: impl Into<String>, style: Style) {
        self.lines.push(Line::styled(text.into(), style));
    }

    fn gap(&mut self) {
        if !self.lines.is_empty() {
            self.lines.push(Line::default());
        }
    }

    fn prose(&mut self, text: &str, columns: usize, style: Style) {
        for line in wrap(text, columns.min(PROSE_COLUMNS)) {
            self.push(line, style);
        }
    }

    /// A whole value. Unlike prose it may use the full width.
    fn value(&mut self, text: &str, columns: usize, style: Style) {
        for line in wrap(text, columns) {
            self.push(line, style);
        }
    }

    /// Labels beside their values, or above them where that would squeeze the
    /// value.
    fn fields(&mut self, fields: &[Field], columns: usize) {
        let beside = columns >= LABEL_COLUMNS + 20
            && fields
                .iter()
                .all(|field| width(field.label) < LABEL_COLUMNS);
        for field in fields {
            if !beside {
                self.push(fit(field.label, columns), Theme::muted());
                self.value(&field.value, columns, Style::new());
                continue;
            }
            let wrapped = wrap(&field.value, columns - LABEL_COLUMNS);
            for (index, value) in wrapped.into_iter().enumerate() {
                let label = if index == 0 { field.label } else { "" };
                self.lines.push(Line::from(vec![
                    Span::styled(pad(label, LABEL_COLUMNS), Theme::muted()),
                    Span::raw(value),
                ]));
            }
        }
    }

    /// Two-line rows share one selection: a mark for terminals and readers
    /// that lose the highlight, and the highlight itself.
    fn row(&mut self, lines: [(String, Style); 2], selected: bool, active: bool, columns: usize) {
        let start = self.lines.len();
        for (index, (text, style)) in lines.into_iter().enumerate() {
            let mark = if selected && index == 0 { "› " } else { "  " };
            let text = pad(&format!("{mark}{text}"), columns);
            let style = match (selected, active) {
                // Without the row's own colour, which would split the highlight.
                (true, true) => Theme::selected().add_modifier(style.add_modifier),
                (true, false) => style.patch(Theme::strong()),
                (false, _) => style,
            };
            self.push(text, style);
        }
        if selected {
            self.selected = Some((start, self.lines.len()));
        }
    }

    fn empty(&mut self, empty: &Empty, columns: usize) {
        self.push(fit(empty.title, columns), Theme::strong());
        self.prose(empty.message, columns, Style::new());
    }

    /// Draws from line `top`, first moving it so that the selection is visible
    /// and the pane does not run past its end. The last column says whether
    /// there is more in either direction.
    fn draw(&self, area: Rect, buffer: &mut Buffer, top: &mut usize) {
        let height = usize::from(area.height);
        if height == 0 || area.width == 0 {
            return;
        }
        if let Some((start, end)) = self.selected {
            // Keep the heading above the first row in view with it.
            let start = if start <= 2 { 0 } else { start };
            *top = (*top).clamp(end.saturating_sub(height).min(start), start);
        }
        *top = (*top).min(self.lines.len().saturating_sub(height));
        for (row, line) in (area.top()..area.bottom()).zip(self.lines.iter().skip(*top)) {
            buffer.set_line(area.x, row, line, area.width);
        }
        let edge = area.right() - 1;
        if *top > 0 {
            buffer.set_string(edge, area.y, "↑", Theme::strong());
        }
        if self.lines.len() > *top + height {
            buffer.set_string(edge, area.bottom() - 1, "↓", Theme::strong());
        }
    }
}

/// Takes `rows` off the top of `area`.
fn take_top(area: &mut Rect, rows: u16) -> Rect {
    let rows = rows.min(area.height);
    let taken = Rect {
        height: rows,
        ..*area
    };
    area.y += rows;
    area.height -= rows;
    taken
}

fn rule(area: Rect, buffer: &mut Buffer) {
    let line = "─".repeat(usize::from(area.width));
    buffer.set_stringn(
        area.x,
        area.y,
        line,
        usize::from(area.width),
        Theme::muted(),
    );
}

impl LedgerScreen {
    /// Draws the whole Ledger into `area` and nothing outside it.
    pub fn draw(&mut self, frame: &mut Frame, mut area: Rect, theme: Theme) {
        area = area.intersection(frame.area());
        if area.is_empty() {
            return;
        }
        let buffer = frame.buffer_mut();
        self.cramped = area.width < SMALLEST.0 || area.height < SMALLEST.1;
        if self.cramped {
            self.draw_too_small(area, buffer);
            return;
        }
        area.x += 1;
        area.width -= 2;
        self.draw_header(take_top(&mut area, 1), buffer, theme);
        rule(take_top(&mut area, 1), buffer);
        area.height -= 1;
        let footer = Rect {
            y: area.bottom(),
            height: 1,
            ..area
        };
        draw_hints(footer, buffer, &self.hints(area.width + 2 >= WIDE));
        self.page = usize::from(area.height).saturating_sub(4).max(1);

        if self.is_veiled() {
            // Unlocked, but this terminal does not have the focus back yet.
        } else if let Some(asking) = &self.asking {
            draw_confirmation(asking, area, buffer, theme);
        } else if self.is_unlocked() {
            if self.section == Section::Activity {
                let cursor = self.draw_filters(&mut area, buffer, theme);
                area = self.draw_notices(area, buffer, theme);
                self.draw_section(area, buffer, theme);
                if let Some(cursor) = cursor {
                    frame.set_cursor_position(cursor);
                }
            } else {
                self.draw_section(area, buffer, theme);
            }
        } else {
            draw_cover(&self.view, area, buffer);
        }
    }

    /// Nothing private fits, so nothing private is shown. Lock still works.
    fn draw_too_small(&self, area: Rect, buffer: &mut Buffer) {
        let columns = usize::from(area.width);
        let mut lines = vec![if self.is_unlocked() {
            format!("{LOCK_LABEL}  {LOCK_KEY}")
        } else {
            LOCKED_LABEL.to_owned()
        }];
        // A waiting decision matters more than the size.
        match self.view.cover() {
            // Resetting needs a confirmation, and there is no room for one.
            Some(cover) if !matches!(self.view, LedgerView::Unreadable) => {
                for &action in cover.actions {
                    lines.push(format!("{}  {}", cover_key_label(action), action.label()));
                }
            }
            _ => {}
        }
        lines.extend(wrap(
            &format!("Oshioki needs {} × {}", SMALLEST.0, SMALLEST.1),
            columns,
        ));
        for (row, line) in (area.top()..area.bottom()).zip(lines) {
            buffer.set_stringn(area.x, row, fit(&line, columns), columns, Style::new());
        }
    }

    /// The title, the sections, and Lock, which is the last thing to give up
    /// its place.
    fn draw_header(&self, area: Rect, buffer: &mut Buffer, theme: Theme) {
        let lock = if self.is_unlocked() {
            Line::from(vec![
                Span::styled(LOCK_LABEL, Theme::strong()),
                Span::raw(format!("  {LOCK_KEY}")),
            ])
        } else {
            Line::styled(LOCKED_LABEL, Theme::strong())
        };
        let columns = usize::from(area.width);
        let room = columns.saturating_sub(lock.width() + 2);
        let mut left = Line::styled(TITLE, theme.accent());
        if self.is_unlocked() {
            let tabs = |all: bool| {
                let mut line = Vec::new();
                for (index, section) in Section::ALL.into_iter().enumerate() {
                    let number = index + 1;
                    let (text, style) = if section == self.section {
                        (format!(" {number} {} ", section.title()), Theme::selected())
                    } else if all {
                        (format!(" {number} {} ", section.title()), Style::new())
                    } else {
                        (format!(" {number} "), Theme::muted())
                    };
                    line.push(Span::styled(text, style));
                }
                line
            };
            let title = [Span::styled(TITLE, theme.accent()), Span::raw("  ")];
            let full = Line::from_iter(title.into_iter().chain(tabs(true)));
            let sections = Line::from(tabs(true));
            left = if full.width() <= room {
                full
            } else if sections.width() <= room {
                sections
            } else {
                Line::from(tabs(false))
            };
        }
        buffer.set_line(area.x, area.y, &left, u16::try_from(room).unwrap_or(0));
        let lock_width = u16::try_from(lock.width()).unwrap_or(area.width);
        buffer.set_line(
            area.right().saturating_sub(lock_width),
            area.y,
            &lock,
            lock_width,
        );
    }

    /// Search and filters share a row, or take one each on a narrow terminal.
    /// Returns where to put the cursor.
    fn draw_filters(&self, area: &mut Rect, buffer: &mut Buffer, theme: Theme) -> Option<Position> {
        let outcome = self.query.outcome.map_or(ANY_OUTCOME, OutcomeFilter::label);
        let service = self.query.service.map_or(ANY_SERVICE, Service::label);
        let chosen = |on: bool| if on { theme.accent() } else { Style::new() };
        let filters = Line::from(vec![
            Span::styled("o ", Theme::strong()),
            Span::styled(outcome, chosen(self.query.outcome.is_some())),
            Span::styled("   s ", Theme::strong()),
            Span::styled(service, chosen(self.query.service.is_some())),
        ]);
        let mut search = take_top(area, 1);
        let filters_width = u16::try_from(filters.width()).unwrap_or(u16::MAX);
        let beside = search.width >= filters_width.saturating_add(24);
        let filter_row = if beside {
            search.width -= filters_width + 2;
            Rect {
                x: search.right() + 2,
                width: filters_width,
                ..search
            }
        } else {
            take_top(area, 1)
        };
        buffer.set_line(filter_row.x, filter_row.y, &filters, filter_row.width);

        // Room for the slash, a space and the cursor.
        let room = usize::from(search.width).saturating_sub(3);
        let typed = escape_for_terminal(&self.query.text);
        let (shown, style) = if typed.is_empty() {
            (fit(SEARCH_LABEL, room), Theme::muted())
        } else if self.searching {
            // Keep the end in view: that is where the cursor is.
            (tail(&typed, room), Theme::strong())
        } else {
            (fit(&typed, room), Theme::strong())
        };
        buffer.set_string(search.x, search.y, "/", Theme::strong());
        buffer.set_stringn(search.x + 2, search.y, &shown, room, style);
        self.searching.then(|| {
            let typed = if typed.is_empty() { 0 } else { width(&shown) };
            let offset = u16::try_from(typed).unwrap_or(0) + 2;
            Position::new((search.x + offset).min(search.right() - 1), search.y)
        })
    }

    /// Returns what is left of `area`. Notices give way on a short terminal.
    fn draw_notices(&self, mut area: Rect, buffer: &mut Buffer, theme: Theme) -> Rect {
        let columns = usize::from(area.width);
        let notices = self.contents().map_or(&[][..], |all| &all.notices);
        for line in notices.iter().flat_map(|notice| wrap(notice, columns)) {
            if area.height <= 6 {
                break;
            }
            let row = take_top(&mut area, 1);
            buffer.set_stringn(row.x, row.y, line, columns, theme.caution());
        }
        rule(take_top(&mut area, 1), buffer);
        area
    }

    fn draw_section(&mut self, area: Rect, buffer: &mut Buffer, theme: Theme) {
        let wide = area.width + 2 >= WIDE;
        let (list, detail) = if wide {
            let list = (area.width / 5 * 2).min(46);
            let gutter = area.x + list + 1;
            for row in area.top()..area.bottom() {
                buffer.set_string(gutter, row, "│", Theme::muted());
            }
            (
                Rect {
                    width: list,
                    ..area
                },
                Rect {
                    x: gutter + 2,
                    width: area.right() - gutter - 2,
                    ..area
                },
            )
        } else {
            (area, area)
        };
        if wide || !self.in_detail {
            let mut top = self.list_top;
            self.list_pane(usize::from(list.width), wide, theme)
                .draw(list, buffer, &mut top);
            self.list_top = top;
        }
        if wide || self.in_detail {
            let mut top = self.detail_top;
            self.detail_pane(usize::from(detail.width), theme)
                .draw(detail, buffer, &mut top);
            self.detail_top = top;
        }
    }

    // ---- Lists --------------------------------------------------------------

    fn list_pane(&self, columns: usize, wide: bool, theme: Theme) -> Pane {
        let mut pane = Pane::default();
        let Some(contents) = self.contents() else {
            return pane;
        };
        match self.section {
            Section::Activity => self.activity_list(contents, &mut pane, columns, theme),
            Section::Connections => self.connections_list(contents, &mut pane, columns),
            Section::Settings => self.settings_list(contents, &mut pane, columns, wide, theme),
        }
        pane
    }

    fn activity_list(&self, contents: &Contents, pane: &mut Pane, columns: usize, theme: Theme) {
        if let Some(empty) = &contents.activity.empty {
            pane.empty(empty, columns);
            return;
        }
        let selected = self.selected_receipt();
        let days = contents.activity.days(&self.query);
        if days.is_empty() {
            pane.empty(&NO_MATCHES, columns);
        }
        for day in days {
            pane.gap();
            pane.push(fit(day.title, columns), Theme::muted());
            for index in day.receipts {
                let receipt = &contents.activity.receipts[index];
                let lines = [
                    (
                        format!("{}  {}", receipt.time, receipt.row_title),
                        theme.outcome(receipt.outcome),
                    ),
                    (format!("       {}", receipt.row_summary), Style::new()),
                ];
                pane.row(lines, selected == Some(index), !self.in_detail, columns);
            }
        }
    }

    fn connections_list(&self, contents: &Contents, pane: &mut Pane, columns: usize) {
        let connections = &contents.connections;
        let row = |pane: &mut Pane, index: usize, name: &str, summary: String| {
            let lines = [(name.to_owned(), Theme::strong()), (summary, Style::new())];
            pane.row(lines, self.connection == index, !self.in_detail, columns);
        };
        let name = connections.this_mac.first();
        let name = name.map_or_else(String::new, |field| field.value.clone());
        row(pane, 0, THIS_MAC, name);
        pane.gap();
        pane.push("Hosts", Theme::muted());
        if let Some(empty) = &connections.empty {
            pane.empty(empty, columns);
        }
        for (index, host) in connections.hosts.iter().enumerate() {
            let services: Vec<_> = host.services.iter().map(|field| field.label).collect();
            row(pane, index + 1, &host.name, services.join(", "));
        }
    }

    /// Without a second pane, the selected setting explains itself in place: a
    /// choice must not be offered without its warning.
    fn settings_list(
        &self,
        contents: &Contents,
        pane: &mut Pane,
        columns: usize,
        wide: bool,
        theme: Theme,
    ) {
        let explain = |pane: &mut Pane, help: &str| {
            if !wide {
                for line in wrap(help, columns.saturating_sub(3).max(1)) {
                    pane.push(format!("  {line}"), Theme::muted());
                }
                if let Some((_, end)) = &mut pane.selected {
                    *end = pane.lines.len();
                }
            }
        };
        let rows = contents.settings.rows();
        for (index, setting) in rows.iter().enumerate() {
            let value = match &setting.control {
                Control::Switch(true) => "On".to_owned(),
                Control::Switch(false) => "Off".to_owned(),
                Control::Days { selected, .. } => days_label(*selected),
            };
            let lines = [
                (setting.label.to_owned(), Theme::strong()),
                (value, Style::new()),
            ];
            pane.row(lines, self.setting == index, !self.in_detail, columns);
            if self.setting == index {
                explain(pane, setting.help);
            }
        }
        pane.gap();
        let lines = [
            (DELETE_LABEL.to_owned(), theme.accent()),
            (String::new(), Style::new()),
        ];
        pane.row(lines, self.setting >= rows.len(), !self.in_detail, columns);
        if self.setting >= rows.len() {
            explain(pane, DELETE_HELP);
        }
        if !wide {
            for notice in &contents.notices {
                pane.gap();
                pane.prose(notice, columns.saturating_sub(1).max(1), theme.caution());
            }
        }
    }

    // ---- Details ------------------------------------------------------------

    fn detail_pane(&self, columns: usize, theme: Theme) -> Pane {
        // One column stays free for the scroll marks.
        let columns = columns.saturating_sub(1).max(1);
        let mut pane = Pane::default();
        let Some(contents) = self.contents() else {
            return pane;
        };
        match self.section {
            Section::Activity => {
                if let Some(index) = self.selected_receipt() {
                    let receipt = &contents.activity.receipts[index];
                    receipt_detail(receipt, &mut pane, columns, theme);
                }
            }
            Section::Connections => {
                let connections = &contents.connections;
                let host = self.connection.checked_sub(1);
                if let Some(host) = host.and_then(|index| connections.hosts.get(index)) {
                    host_detail(host, &mut pane, columns, theme);
                    pane.gap();
                    pane.prose(&connections.note, columns, Theme::muted());
                } else {
                    pane.push(THIS_MAC, Theme::strong());
                    pane.gap();
                    pane.fields(&connections.this_mac, columns);
                    pane.gap();
                    pane.prose(connections.this_mac_note, columns, Theme::muted());
                }
            }
            Section::Settings => {
                let rows = contents.settings.rows();
                if let Some(setting) = rows.get(self.setting) {
                    pane.prose(setting.label, columns, Theme::strong());
                    pane.gap();
                    pane.prose(setting.help, columns, Style::new());
                    if let Control::Days { selected, options } = &setting.control {
                        pane.gap();
                        for &days in options {
                            let mark = if days == *selected { "›" } else { " " };
                            pane.push(format!("{mark} {}", days_label(days)), Style::new());
                        }
                    }
                } else {
                    pane.push(DELETE_LABEL, theme.accent());
                    pane.gap();
                    pane.prose(DELETE_HELP, columns, Style::new());
                }
                for notice in &contents.notices {
                    pane.gap();
                    pane.prose(notice, columns, theme.caution());
                }
            }
        }
        pane
    }

    // ---- Footer -------------------------------------------------------------

    /// Keys that work right now, most useful first: the end is what a narrow
    /// terminal loses.
    fn hints(&self, wide: bool) -> Vec<(&'static str, &'static str)> {
        if self.asking.is_some() {
            return vec![("Return", "Choose"), ("← →", "Move"), ("Esc", CANCEL_LABEL)];
        }
        if !self.is_unlocked() {
            return match self.view {
                // The touch panel has the keyboard and drops other keys.
                LedgerView::Unlocking => vec![("Esc", CANCEL_LABEL)],
                LedgerView::Handoff(_) => vec![("Ctrl-C", "Quit")],
                _ => vec![("q", "Quit")],
            };
        }
        if self.searching {
            return vec![("Return", "Keep"), ("Esc", "Clear"), ("↓", "Go to list")];
        }
        if self.in_detail {
            let back = if wide { "Back to list" } else { "Back" };
            return vec![
                ("Esc", back),
                ("↑ ↓", "Scroll"),
                ("Tab", "Section"),
                ("q", "Quit"),
            ];
        }
        let mut hints = vec![("↑ ↓", "Select")];
        match self.section {
            Section::Activity => {
                hints.extend([("Return", "Details"), ("/", "Search")]);
                if self.is_filtered() {
                    hints.push(("Esc", "Show all"));
                }
            }
            Section::Connections => hints.push(("Return", "Details")),
            Section::Settings => {
                let rows = self.contents().map(|contents| contents.settings.rows());
                let control = rows.as_ref().and_then(|rows| rows.get(self.setting));
                hints.push(match control.map(|row| &row.control) {
                    Some(Control::Days { .. }) => ("← →", "Change"),
                    Some(Control::Switch(_)) => ("Return", "Change"),
                    None => ("Return", "Delete"),
                });
            }
        }
        hints.extend([("Tab", "Section"), ("q", "Quit")]);
        hints
    }
}

fn receipt_detail(receipt: &Receipt, pane: &mut Pane, columns: usize, theme: Theme) {
    pane.value(&receipt.row_title, columns, theme.outcome(receipt.outcome));
    pane.value(&receipt.title, columns, Theme::strong());
    pane.prose(receipt.statement, columns, Style::new());
    pane.gap();
    pane.push(fit(&receipt.command_label, columns), Theme::muted());
    pane.value(&receipt.command, columns, Theme::strong());
    pane.gap();
    pane.fields(&receipt.fields, columns);
}

fn host_detail(host: &Host, pane: &mut Pane, columns: usize, theme: Theme) {
    pane.value(&host.name, columns, Theme::strong());
    pane.gap();
    pane.push(fit(SERVICES_TITLE, columns), Theme::muted());
    // These labels are service names, too long to share the label column.
    for service in &host.services {
        pane.value(service.label, columns, Style::new());
        for line in wrap(&service.value, columns.saturating_sub(2)) {
            pane.push(format!("  {line}"), Style::new());
        }
    }
    pane.gap();
    pane.value(&host.devices_title, columns, Theme::muted());
    for device in &host.devices {
        let text = match device.note {
            Some(note) => format!("{} · {note}", device.name),
            None => device.name.clone(),
        };
        for (index, line) in wrap(&text, columns.saturating_sub(2)).iter().enumerate() {
            let mark = if index == 0 { "• " } else { "  " };
            pane.push(format!("{mark}{line}"), Style::new());
        }
    }
    if let Some(note) = host.devices_note {
        pane.gap();
        pane.prose(note, columns, theme.caution());
    }
}

/// Places a short pane a little above the middle, where a dialog would be.
fn draw_centered(pane: &Pane, area: Rect, buffer: &mut Buffer) {
    let columns = pane.lines.iter().map(Line::width).max().unwrap_or(0);
    let columns = u16::try_from(columns).unwrap_or(area.width).min(area.width);
    let rows = u16::try_from(pane.lines.len()).unwrap_or(area.height);
    let spare = area.height.saturating_sub(rows);
    let area = Rect {
        x: area.x + (area.width - columns) / 2,
        y: area.y + spare / 3,
        width: columns,
        height: area.height - spare / 3,
    };
    pane.draw(area, buffer, &mut 0);
}

fn draw_cover(view: &LedgerView, area: Rect, buffer: &mut Buffer) {
    let Some(cover) = view.cover() else {
        return;
    };
    let columns = usize::from(area.width).min(PROSE_COLUMNS);
    let mut pane = Pane::default();
    // The actions come before the explanation when there is no room for both.
    let roomy = area.height >= 9;
    pane.prose(&cover.title, columns, Theme::strong());
    if roomy {
        pane.gap();
        pane.prose(cover.message, columns, Style::new());
        pane.gap();
    }
    for &action in cover.actions {
        pane.lines.push(Line::from(vec![
            Span::styled(format!(" {} ", cover_key_label(action)), Theme::selected()),
            Span::raw(format!("  {}", action.label())),
        ]));
    }
    if !roomy {
        pane.prose(cover.message, columns, Style::new());
    }
    draw_centered(&pane, area, buffer);
}

fn draw_confirmation(asking: &Asking, area: Rect, buffer: &mut Buffer, theme: Theme) {
    let columns = usize::from(area.width).min(PROSE_COLUMNS);
    let mut pane = Pane::default();
    let confirmation = &asking.confirmation;
    pane.prose(&confirmation.title, columns, Theme::strong());
    pane.gap();
    pane.prose(&confirmation.message, columns, Style::new());
    pane.gap();
    let choice = |label: &str, selected: bool, style: Style| {
        if selected {
            Span::styled(format!("[ {label} ]"), style.patch(Theme::selected()))
        } else {
            Span::styled(format!("  {label}  "), style)
        }
    };
    let choices = [
        choice(CANCEL_LABEL, !asking.confirm_selected, Style::new()),
        choice(
            confirmation.confirm,
            asking.confirm_selected,
            theme.accent(),
        ),
    ];
    let line = Line::from_iter(choices);
    if line.width() <= columns {
        pane.lines.push(line);
    } else {
        pane.lines.extend(line.spans.into_iter().map(Line::from));
    }
    // The choices are what must stay visible on a short terminal.
    let end = pane.lines.len();
    pane.selected = Some((end - 1, end));
    draw_centered(&pane, area, buffer);
}

fn draw_hints(area: Rect, buffer: &mut Buffer, hints: &[(&'static str, &'static str)]) {
    let mut line = Line::default();
    for (key, label) in hints {
        let gap = if line.spans.is_empty() { "" } else { "   " };
        let needed = width(gap) + width(key) + 1 + width(label);
        if line.width() + needed > usize::from(area.width) {
            break;
        }
        line.push_span(Span::raw(gap));
        line.push_span(Span::styled(*key, Theme::strong()));
        line.push_span(Span::styled(format!(" {label}"), Theme::muted()));
    }
    buffer.set_line(area.x, area.y, &line, area.width);
}

/// The end of `text` that fits in `columns`.
fn tail(text: &str, columns: usize) -> String {
    let mut start = 0;
    let mut left = width(text);
    for character in text.chars() {
        if left <= columns {
            break;
        }
        start += character.len_utf8();
        left = width(&text[start..]);
    }
    text[start..].to_owned()
}
