#!/usr/bin/env Rscript
# Figures and tables for one network-emulation run (scripts/run_matrix.sh).
#
# Reads every cell of the run (per-query CSVs, per-query packet statistics,
# CoreDNS CPU samples, bench metadata) and writes print-ready figures, as
# vector PDF for LaTeX and 300 dpi PNG, plus the numbers behind each figure
# as CSV. Figures are sized for IEEE columns: 3.5 in single, 7.16 in double.
#
# Usage, from practical-part/:
#   Rscript analysis/plots.R [run-dir] [out-dir]
# Defaults: the newest run under benchmarks/results/netem, and <run-dir>/figures.
# Packages: ggplot2, dplyr, tidyr, readr, scales, jsonlite.

suppressPackageStartupMessages({
  library(ggplot2)
  library(dplyr)
  library(tidyr)
  library(readr)
  library(scales)
  library(jsonlite)
})

args <- commandArgs(trailingOnly = TRUE)
run_dir <- if (length(args) >= 1) args[[1]] else {
  runs <- list.dirs("../benchmarks/results/netem", recursive = FALSE)
  runs <- sort(runs[file.exists(file.path(runs, "summary.csv"))])
  if (length(runs) == 0) stop("no run with summary.csv under benchmarks/results/netem")
  tail(runs, 1)
}
out_dir <- if (length(args) >= 2) args[[2]] else file.path(run_dir, "figures")
data_dir <- file.path(out_dir, "data")
dir.create(data_dir, recursive = TRUE, showWarnings = FALSE)

# ---- Style -----------------------------------------------------------------
# Categorical slots 1 and 2 of the reference palette, validated as a pair
# (CVD dE 26.6, normal-vision dE 35.2). Orange is below 3:1 on white, so every
# figure also identifies series by shape or direct label, and ships its data.
configs <- c(ecdsa = "ECDSA P-256", mldsa44 = "ML-DSA-44")
series <- c("ECDSA P-256" = "#257de0", "ML-DSA-44" = "#f47230")
shapes <- c("ECDSA P-256" = 21, "ML-DSA-44" = 24) # circle, triangle
ink <- "#191919"
ink_2 <- "#666666"
grid_ink <- "#e7e7e7"
axis_ink <- "#c2c2c2"
font <- "Helvetica"
label_size <- 2.4 # mm, about 7 pt

theme_report <- function() {
  theme_minimal(base_size = 8, base_family = font) +
    theme(
      text = element_text(colour = ink),
      axis.text = element_text(colour = ink_2),
      axis.title = element_text(colour = ink_2),
      axis.line = element_line(colour = axis_ink, linewidth = 0.3),
      axis.ticks = element_line(colour = axis_ink, linewidth = 0.3),
      axis.ticks.length = unit(2, "pt"),
      panel.grid.minor = element_blank(),
      panel.grid.major = element_line(colour = grid_ink, linewidth = 0.3),
      panel.spacing = unit(8, "pt"),
      strip.text = element_text(colour = ink, face = "bold", hjust = 0, size = 7.5),
      legend.position = "top",
      legend.justification = "left",
      legend.title = element_blank(),
      legend.text = element_text(colour = ink_2),
      legend.margin = margin(0, 0, 0, 0),
      legend.box.spacing = unit(2, "pt"),
      legend.key.height = unit(8, "pt"),
      plot.margin = margin(3, 6, 3, 3)
    )
}

# Output devices: Cairo where it loads (Linux, Windows, macOS with XQuartz),
# else macOS Quartz; both embed fonts and handle Unicode. Base pdf() is the
# last resort; it does not embed the font.
cairo_works <- local({
  f <- tempfile(fileext = ".pdf")
  before <- dev.cur()
  ok <- tryCatch(suppressWarnings({
    cairo_pdf(f)
    opened <- dev.cur() != before # no device opens when the Cairo library fails to load
    if (opened) {
      plot.new()
      dev.off()
    }
    opened
  }), error = function(e) FALSE)
  ok && file.exists(f) && file.size(f) > 0
})
quartz_works <- !cairo_works && isTRUE(capabilities("aqua"))
pdf_device <- if (cairo_works) {
  cairo_pdf
} else if (quartz_works) {
  function(filename, width, height, ...) {
    grDevices::quartz(file = filename, type = "pdf", width = width, height = height, family = font)
  }
} else {
  function(filename, width, height, ...) {
    grDevices::pdf(filename, width = width, height = height, family = font, useDingbats = FALSE)
  }
}
png_device <- if (cairo_works) {
  function(filename, width, height, ...) {
    grDevices::png(filename, width = width, height = height, units = "in", res = 300,
      type = "cairo", bg = "white")
  }
} else if (quartz_works) {
  function(filename, width, height, ...) {
    grDevices::quartz(file = filename, type = "png", width = width, height = height,
      dpi = 300, bg = "white", family = font)
  }
} else {
  function(filename, width, height, ...) {
    grDevices::png(filename, width = width, height = height, units = "in", res = 300, bg = "white")
  }
}

save_figure <- function(plot, name, width, height, data) {
  for (ext in c("pdf", "png")) {
    path <- file.path(out_dir, paste0(name, ".", ext))
    unlink(path)
    ggsave(path, plot, width = width, height = height, units = "in",
      device = if (ext == "pdf") pdf_device else png_device)
    if (!file.exists(path) || file.size(path) == 0) stop("could not write ", path)
  }
  data <- mutate(data, across(where(is.double), \(x) round(x, 3)))
  write_csv(data, file.path(data_dir, paste0(name, ".csv")))
  message("wrote ", file.path(out_dir, name), ".{pdf,png}")
}

# Nearest-rank percentile, as in cmd/netsummary.
pct <- function(x, p) unname(quantile(x, p, type = 1))

# Wilson score interval for a binomial proportion.
wilson <- function(x, n, z = 1.96) {
  p <- x / n
  centre <- (p + z^2 / (2 * n)) / (1 + z^2 / n)
  half <- z * sqrt(p * (1 - p) / n + z^2 / (4 * n^2)) / (1 + z^2 / n)
  tibble(low = centre - half, high = centre + half)
}

# ---- Data ------------------------------------------------------------------
query_cols <- cols(
  query_id = col_integer(), config = col_character(), qtype = col_character(),
  delay_ms = col_double(), loss_pct = col_double(),
  start_unix_ns = col_skip(), end_unix_ns = col_skip(),
  outcome = col_character(), error = col_character(),
  latency_ms = col_double(), udp_ms = col_double(), tcp_ms = col_double(),
  udp_attempts = col_integer(), tcp_fallback = col_logical(),
  udp_bytes = col_integer(), tcp_bytes = col_integer(), verify_us = col_double(),
  udp_ports = col_character(), tcp_port = col_integer()
)
packet_cols <- cols(
  query_id = col_integer(), qtype = col_skip(), outcome = col_skip(),
  packets = col_integer(), wire_bytes = col_integer(),
  critical_packets = col_integer(), tcp_retransmissions = col_integer(),
  udp_attempts = col_skip(), affected = col_logical()
)

read_cell <- function(dir) {
  meta <- fromJSON(file.path(dir, "meta.json"))
  cpu <- scan(file.path(dir, "server-cpu.txt"), quiet = TRUE)
  sent <- meta$count + meta$warmup + meta$key_auth_attempts
  read_csv(file.path(dir, "queries.csv"), col_types = query_cols, progress = FALSE) |>
    left_join(read_csv(file.path(dir, "query_packets.csv"), col_types = packet_cols,
      progress = FALSE), by = "query_id") |>
    mutate(
      server_cpu_us = (cpu[2] - cpu[1]) / 1e3 / sent,
      client_cpu_us = (meta$client_cpu_user_ns + meta$client_cpu_system_ns) / 1e3 / meta$count
    )
}

cells <- list.dirs(run_dir, recursive = FALSE)
cells <- cells[file.exists(file.path(cells, "query_packets.csv"))]
if (length(cells) == 0) stop("no cells with query_packets.csv in ", run_dir, "; run cmd/netsummary first")
queries <- bind_rows(lapply(cells, read_cell)) |>
  mutate(
    config = factor(configs[config], levels = configs),
    qtype = factor(qtype, levels = c("A", "DNSKEY")),
    rtt = 2 * delay_ms,
    ok = outcome == "ok"
  )
message(sprintf("%s: %d cells, %d queries", basename(run_dir), length(cells), nrow(queries)))

short <- c("ECDSA P-256" = "ECDSA", "ML-DSA-44" = "ML-DSA-44")
rtt_label <- function(x) paste0("RTT ", x, " ms")

# ---- Figure 1: size per lookup (RQ1) -----------------------------------------
lossless <- queries |> filter(loss_pct == 0)
measures <- c("Wire bytes per lookup", "Packets per lookup")
fig1 <- lossless |>
  filter(ok) |>
  group_by(config, qtype) |>
  summarise(wire_bytes = pct(wire_bytes, 0.5), packets = pct(packets, 0.5), queries = n(),
    .groups = "drop") |>
  pivot_longer(c(wire_bytes, packets), names_to = "measure", values_to = "value") |>
  mutate(measure = factor(measure, c("wire_bytes", "packets"), measures)) |>
  group_by(measure, qtype) |>
  mutate(ratio = value / value[config == "ECDSA P-256"]) |>
  ungroup() |>
  mutate(
    row = factor(paste(short[as.character(config)], qtype, sep = " · "),
      levels = rev(paste(rep(short, each = 2), c("A", "DNSKEY"), sep = " · "))),
    label = ifelse(config == "ML-DSA-44",
      sprintf("%s (%.1f×)", comma(value, accuracy = 1), ratio), comma(value, accuracy = 1))
  )
p1 <- ggplot(fig1, aes(value, row, fill = config)) +
  geom_col(width = 0.62) +
  geom_text(aes(label = label), hjust = -0.1, size = label_size, family = font, colour = ink) +
  facet_wrap(~measure, nrow = 1, scales = "free_x") +
  scale_x_continuous(labels = label_comma(), expand = expansion(mult = c(0, 0.42)), n.breaks = 4) +
  scale_fill_manual(values = series) +
  labs(x = NULL, y = NULL) +
  theme_report() +
  theme(panel.grid.major.y = element_blank())
save_figure(p1, "fig1_size", 7.16, 1.55, fig1 |> select(measure, config, qtype, value, ratio, queries))

# ---- Figure 2: CPU per query ---------------------------------------------------
# Back-to-back queries only (smallest delay, no loss). With delay, CoreDNS idles
# between packets and each wake-up of the Go runtime costs CPU: 1-5 ms more per
# query in this run, which would bury the signing cost.
cpu_cells <- lossless |> filter(delay_ms == min(delay_ms))
cpu_measures <- c("CoreDNS server (sign and answer)", "Client (exchange and verify)")
fig6 <- cpu_cells |>
  distinct(config, server_cpu_us, client_cpu_us) |>
  pivot_longer(c(server_cpu_us, client_cpu_us), names_to = "measure", values_to = "cpu_us") |>
  mutate(measure = factor(measure, c("server_cpu_us", "client_cpu_us"), cpu_measures)) |>
  group_by(measure) |>
  mutate(ratio = cpu_us / cpu_us[config == "ECDSA P-256"]) |>
  ungroup() |>
  mutate(
    row = factor(as.character(config), levels = rev(configs)),
    label = ifelse(config == "ML-DSA-44", sprintf("%.0f (%.1f×)", cpu_us, ratio), sprintf("%.0f", cpu_us))
  )
p6 <- ggplot(fig6, aes(cpu_us, row, fill = config)) +
  geom_col(width = 0.55) +
  geom_text(aes(label = label), hjust = -0.1, size = label_size, family = font, colour = ink) +
  facet_wrap(~measure, ncol = 1) +
  scale_x_continuous(expand = expansion(mult = c(0, 0.3)), n.breaks = 4) +
  scale_fill_manual(values = series, guide = "none") +
  labs(x = "CPU time per query (µs), back-to-back queries", y = NULL) +
  theme_report() +
  theme(panel.grid.major.y = element_blank())
save_figure(p6, "fig2_cpu", 3.5, 1.7, fig6 |> select(measure, config, cpu_us, ratio))

# ---- Figure 3: latency versus the round-trip model ---------------------------
fig2 <- lossless |>
  filter(ok) |>
  group_by(config, rtt) |>
  summarise(p50 = pct(latency_ms, 0.5), p05 = pct(latency_ms, 0.05), p95 = pct(latency_ms, 0.95),
    queries = n(), .groups = "drop") |>
  mutate(k = ifelse(config == "ML-DSA-44", 3, 1), model_ms = k * rtt)
max_rtt <- max(fig2$rtt)
model2 <- fig2 |> distinct(config, k) |>
  reframe(rtt = c(0, max_rtt), .by = c(config, k)) |>
  mutate(model_ms = k * rtt)
ends2 <- fig2 |> filter(rtt == max_rtt)
p2 <- ggplot(fig2, aes(rtt, p50, colour = config)) +
  geom_line(data = model2, aes(y = model_ms), linetype = "22", linewidth = 0.4, show.legend = FALSE) +
  geom_line(linewidth = 0.7) +
  geom_point(aes(shape = config, fill = config), size = 2, stroke = 0.5, colour = "white") +
  geom_text(data = ends2, aes(label = sprintf("%.0f ms", p50)), hjust = 1.15, vjust = -0.7,
    size = label_size, family = font, colour = ink, show.legend = FALSE) +
  annotate("text", x = max_rtt * 0.75, y = 3 * max_rtt * 0.75, label = "model k = 3",
    hjust = 1.15, vjust = -0.3, size = label_size, family = font, colour = ink_2) +
  annotate("text", x = max_rtt * 0.75, y = max_rtt * 0.75, label = "model k = 1",
    hjust = -0.1, vjust = 1.6, size = label_size, family = font, colour = ink_2) +
  scale_colour_manual(values = series) +
  scale_fill_manual(values = series) +
  scale_shape_manual(values = shapes) +
  scale_x_continuous(breaks = sort(unique(fig2$rtt))) +
  scale_y_continuous(breaks = pretty_breaks(6), expand = expansion(mult = c(0.02, 0.08))) +
  labs(x = "Nominal RTT = 2 × one-way delay (ms)", y = "Median latency (ms)",
    caption = "Solid: measured median, no loss. Dashed: model T = k · RTT.") +
  theme_report() +
  theme(plot.caption = element_text(colour = ink_2, hjust = 0, size = 6.5))
save_figure(p2, "fig3_latency_model", 3.5, 2.5, fig2)

# ---- Figure 4: latency under loss (RQ2) --------------------------------------
fig3 <- queries |>
  group_by(config, rtt, loss_pct) |>
  summarise(
    p50 = pct(latency_ms[ok], 0.5), p95 = pct(latency_ms[ok], 0.95),
    success_pct = 100 * mean(ok), queries = n(), .groups = "drop"
  )
fig3_long <- fig3 |>
  pivot_longer(c(p50, p95), names_to = "statistic", values_to = "latency_ms") |>
  mutate(statistic = factor(statistic, c("p50", "p95"), c("Median", "95th percentile")))
p3 <- ggplot(fig3_long, aes(loss_pct, latency_ms, colour = config,
  group = interaction(config, statistic))) +
  geom_line(aes(linetype = statistic), linewidth = 0.6) +
  geom_point(data = \(d) filter(d, statistic == "Median"),
    aes(shape = config, fill = config), size = 1.7, stroke = 0.4, colour = "white") +
  facet_wrap(~rtt, nrow = 1, labeller = as_labeller(rtt_label)) +
  scale_colour_manual(values = series) +
  scale_fill_manual(values = series) +
  scale_shape_manual(values = shapes) +
  scale_linetype_manual(values = c("Median" = "solid", "95th percentile" = "22")) +
  scale_x_continuous(breaks = sort(unique(fig3$loss_pct))) +
  scale_y_log10(breaks = 10^(-1:4), labels = label_number(drop0trailing = TRUE, big.mark = ",")) +
  labs(x = "Loss per direction (%)", y = "Latency (ms, log scale)") +
  guides(
    colour = guide_legend(order = 1, override.aes = list(linetype = "solid")),
    shape = guide_legend(order = 1), fill = guide_legend(order = 1),
    linetype = guide_legend(order = 2, override.aes = list(colour = ink_2))
  ) +
  theme_report()
save_figure(p3, "fig4_latency_loss", 7.16, 2.3, fig3)

# ---- Figure 5: latency distribution at one RTT -------------------------------
# Failed lookups never complete, so each curve ends at the success rate.
ecdf_rtt <- if (100 %in% queries$rtt) 100 else sort(unique(queries$rtt))[2]
fig4 <- queries |>
  filter(rtt == ecdf_rtt) |>
  group_by(config, loss_pct) |>
  mutate(total = n()) |>
  filter(ok) |>
  arrange(latency_ms, .by_group = TRUE) |>
  mutate(completed_pct = 100 * row_number() / total) |>
  ungroup() |>
  select(config, loss_pct, latency_ms, completed_pct)
fig4 <- bind_rows(
  fig4 |> group_by(config, loss_pct) |> slice_min(latency_ms, n = 1, with_ties = FALSE) |>
    mutate(completed_pct = 0) |> ungroup(),
  fig4
) |>
  arrange(config, loss_pct, latency_ms, completed_pct)
loss_label <- function(x) paste0(x, " % loss")
first_loss <- min(fig4$loss_pct)
tags4 <- fig4 |>
  filter(loss_pct == first_loss, completed_pct >= 50) |>
  group_by(config) |>
  slice_min(latency_ms, n = 1, with_ties = FALSE) |>
  ungroup() |>
  mutate(completed_pct = 50)
p4 <- ggplot(fig4, aes(latency_ms, completed_pct, colour = config)) +
  geom_step(linewidth = 0.6, direction = "hv") +
  geom_text(data = tags4, aes(label = short[as.character(config)]), hjust = -0.12,
    size = label_size, family = font, show.legend = FALSE) +
  facet_wrap(~loss_pct, nrow = 1, labeller = as_labeller(loss_label)) +
  scale_colour_manual(values = series) +
  scale_x_log10(breaks = c(100, 300, 1000, 3000), labels = label_comma()) +
  scale_y_continuous(breaks = seq(0, 100, 25), limits = c(0, 100)) +
  labs(x = sprintf("Latency (ms, log scale), RTT %d ms", ecdf_rtt), y = "Lookups completed (%)") +
  theme_report()
save_figure(p4, "fig5_latency_ecdf", 7.16, 2.1, fig4)

# ---- Figure 6: packet-loss model ---------------------------------------------
critical <- lossless |>
  filter(ok) |>
  group_by(config, qtype) |>
  summarise(n_critical = pct(critical_packets, 0.5), .groups = "drop")
fig5 <- queries |>
  group_by(config, qtype, loss_pct) |>
  summarise(hit = sum(affected), queries = n(), .groups = "drop") |>
  left_join(critical, by = c("config", "qtype")) |>
  mutate(
    observed_pct = 100 * hit / queries,
    predicted_pct = 100 * (1 - (1 - loss_pct / 100)^n_critical)
  )
ci <- wilson(fig5$hit, fig5$queries)
fig5 <- fig5 |> mutate(ci_low_pct = 100 * ci$low, ci_high_pct = 100 * ci$high)
model5 <- critical |>
  reframe(loss_pct = seq(0, max(fig5$loss_pct), length.out = 101), .by = c(config, qtype, n_critical)) |>
  mutate(predicted_pct = 100 * (1 - (1 - loss_pct / 100)^n_critical))
tags5 <- model5 |>
  filter(abs(loss_pct - 0.7 * max(loss_pct)) == min(abs(loss_pct - 0.7 * max(loss_pct)))) |>
  mutate(label = paste0("n = ", n_critical))
p5 <- ggplot(fig5, aes(loss_pct, colour = config)) +
  geom_line(data = model5, aes(y = predicted_pct), linetype = "22", linewidth = 0.45,
    show.legend = FALSE) +
  geom_errorbar(aes(ymin = ci_low_pct, ymax = ci_high_pct), width = 0.35, linewidth = 0.35,
    show.legend = FALSE) +
  geom_point(aes(y = observed_pct, shape = config, fill = config), size = 1.8, stroke = 0.4,
    colour = "white") +
  geom_text(data = tags5, aes(y = predicted_pct, label = label), hjust = 1.15, vjust = -0.5,
    size = label_size, family = font, colour = ink_2) +
  facet_wrap(~qtype, nrow = 1) +
  scale_colour_manual(values = series) +
  scale_fill_manual(values = series) +
  scale_shape_manual(values = shapes) +
  scale_x_continuous(breaks = sort(unique(fig5$loss_pct))) +
  scale_y_continuous(labels = label_number(suffix = " %"), expand = expansion(mult = c(0.02, 0.1))) +
  labs(x = "Loss per direction, p (%)", y = "Lookups hit by loss",
    caption = "Points: observed, 95 % Wilson interval, all delays pooled.\nDashed: P = 1 − (1 − p)^n, n critical packets per lookup.") +
  theme_report() +
  theme(plot.caption = element_text(colour = ink_2, hjust = 0, size = 6.5))
save_figure(p5, "fig6_loss_model", 3.5, 2.6, fig5)

# ---- Key numbers ---------------------------------------------------------------
ratio <- fig2 |> select(config, rtt, p50) |> pivot_wider(names_from = config, values_from = p50) |>
  filter(rtt > 0) |> mutate(ratio = .data[["ML-DSA-44"]] / .data[["ECDSA P-256"]])
message(sprintf("ML-DSA-44 / ECDSA median latency without loss: %s",
  paste(sprintf("%.2f× at RTT %g", ratio$ratio, ratio$rtt), collapse = ", ")))
message("Figures and data in ", out_dir)
