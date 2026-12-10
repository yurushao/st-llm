package server

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"math"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"

	"stllm/internal/auth"
	"stllm/internal/core"
)

// Spend capture rate (LiteLLM: GET /spend/capture_rate): how much of what a provider billed did the gateway
// record? A rate well under 1 means traffic reaches the provider around the gateway (keys used directly) or
// prices are configured too low; well over 1 means prices are configured too high.
//
//	GET /spend/capture_rate?provider=openai&start_date=2026-09-01&end_date=2026-09-30
//	    [&billed_amount=1234.5&billed_currency=CNY|USD]   the provider's bill for the range, entered by hand
//	    [&threshold=0.9&upper_threshold=1.1]
//
// The bill comes from one of two places:
//   - billed_amount: the figure from the provider's invoice or billing console. Works for every provider; this
//     is the way for vendors without a billing API the gateway reads (all the domestic ones).
//   - provider=openai without billed_amount: the OpenAI organization Costs API, read with the admin key in the
//     gateway's OPENAI_ADMIN_KEY environment variable (503 naming the variable when it is not set).
//
// Captured spend is the sum of the daily rollup for the provider's deployments, in CNY; a USD bill is converted
// with general.usd_to_cny. Days are the gateway's calendar days (server.timezone); OpenAI's are UTC days, so
// compare whole ranges rather than single days unless the gateway runs in UTC.

const captureRateMaxDays = 92

// openAICostsBase is the OpenAI admin API root; OPENAI_ADMIN_API_BASE overrides it (tests, egress proxies).
func openAICostsBase() string {
	if v := strings.TrimRight(os.Getenv("OPENAI_ADMIN_API_BASE"), "/"); v != "" {
		return v
	}
	return "https://api.openai.com/v1"
}

// openAIBilledUSD sums the organization's costs for [start, end) as reported by the OpenAI Costs API.
func openAIBilledUSD(ctx context.Context, adminKey string, start, end time.Time) (float64, error) {
	client := &http.Client{Timeout: 20 * time.Second}
	total, page := 0.0, ""
	for i := 0; i < 20; i++ { // 20 pages of up to 180 daily buckets is far beyond the allowed range
		q := url.Values{"start_time": {strconv.FormatInt(start.Unix(), 10)}, "end_time": {strconv.FormatInt(end.Unix(), 10)},
			"bucket_width": {"1d"}, "limit": {"180"}}
		if page != "" {
			q.Set("page", page)
		}
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, openAICostsBase()+"/organization/costs?"+q.Encode(), nil)
		if err != nil {
			return 0, err
		}
		req.Header.Set("Authorization", "Bearer "+adminKey)
		resp, err := client.Do(req)
		if err != nil {
			return 0, fmt.Errorf("request failed: %w", err)
		}
		body, rerr := io.ReadAll(io.LimitReader(resp.Body, 8<<20))
		resp.Body.Close()
		if rerr != nil {
			return 0, rerr
		}
		if resp.StatusCode != http.StatusOK {
			return 0, fmt.Errorf("status %d", resp.StatusCode)
		}
		var out struct {
			Data []struct {
				Results []struct {
					Amount struct {
						Value    float64 `json:"value"`
						Currency string  `json:"currency"`
					} `json:"amount"`
				} `json:"results"`
			} `json:"data"`
			HasMore  bool   `json:"has_more"`
			NextPage string `json:"next_page"`
		}
		if err := json.Unmarshal(body, &out); err != nil {
			return 0, fmt.Errorf("unexpected response: %w", err)
		}
		for _, b := range out.Data {
			for _, r := range b.Results {
				if c := strings.ToLower(r.Amount.Currency); c != "" && c != "usd" {
					return 0, fmt.Errorf("unexpected bill currency %q", truncate(r.Amount.Currency, 8))
				}
				total += r.Amount.Value
			}
		}
		if !out.HasMore || out.NextPage == "" {
			return total, nil
		}
		page = out.NextPage
	}
	return 0, fmt.Errorf("too many pages")
}

func (a *App) captureRate(w http.ResponseWriter, r *http.Request, _ *auth.Identity) error {
	rs, ok := a.store.(core.ReportStore)
	if !ok {
		return core.NewError(http.StatusNotImplemented, core.CodeInternal, "当前存储后端不支持用量报表")
	}
	q := r.URL.Query()
	provider := strings.ToLower(strings.TrimSpace(q.Get("provider")))
	if provider == "" {
		provider = "openai"
	}
	if len(provider) > 64 {
		return paramErr("provider", "provider 无效")
	}
	startS, endS := q.Get("start_date"), q.Get("end_date")
	start, err1 := time.ParseInLocation("2006-01-02", startS, a.loc)
	end, err2 := time.ParseInLocation("2006-01-02", endS, a.loc)
	if err1 != nil || err2 != nil {
		return core.ErrBadRequest("start_date / end_date 必须为 YYYY-MM-DD")
	}
	if end.Before(start) {
		return core.ErrBadRequest("end_date 不能早于 start_date (end_date must not be before start_date)")
	}
	if int(end.Sub(start).Hours()/24) >= captureRateMaxDays {
		return core.ErrBadRequest(fmt.Sprintf("日期范围过大, 最多 %d 天 (date range too large)", captureRateMaxDays))
	}
	ratio := func(name string, def, lo, hi float64) (float64, error) {
		s := q.Get(name)
		if s == "" {
			return def, nil
		}
		v, err := strconv.ParseFloat(s, 64)
		if err != nil || math.IsNaN(v) || v <= lo || v > hi {
			return 0, paramErr(name, name+" 取值无效")
		}
		return v, nil
	}
	threshold, err := ratio("threshold", 0.9, 0, 1)
	if err != nil {
		return err
	}
	upper, err := ratio("upper_threshold", 1.1, 1, 1e6)
	if err != nil {
		return err
	}

	cfg := a.cfg.Load()
	var billed float64
	source := "manual"
	if s := q.Get("billed_amount"); s != "" {
		v, perr := strconv.ParseFloat(s, 64)
		if perr != nil || math.IsNaN(v) || math.IsInf(v, 0) || v < 0 {
			return paramErr("billed_amount", "billed_amount 必须是非负数")
		}
		switch strings.ToUpper(q.Get("billed_currency")) {
		case "", "CNY":
			billed = v
		case "USD":
			billed = v * cfg.General.USDToCNY
		default:
			return paramErr("billed_currency", "billed_currency 仅支持 CNY / USD")
		}
	} else {
		if provider != "openai" {
			return paramErr("billed_amount", "网关无法读取厂商 "+provider+" 的账单接口, 请用 billed_amount 填入账单金额 (only the openai bill can be read automatically)")
		}
		adminKey := os.Getenv("OPENAI_ADMIN_KEY")
		if adminKey == "" {
			return core.NewError(http.StatusServiceUnavailable, core.CodeInternal,
				"OPENAI_ADMIN_KEY is not set on the proxy, so the openai bill cannot be read (未设置 OPENAI_ADMIN_KEY; 也可以用 billed_amount 手工填入账单金额)")
		}
		ctx, cancel := context.WithTimeout(r.Context(), 60*time.Second)
		defer cancel()
		// OpenAI buckets are UTC days: read the UTC days with the same dates as the requested range.
		us := time.Date(start.Year(), start.Month(), start.Day(), 0, 0, 0, 0, time.UTC)
		ue := time.Date(end.Year(), end.Month(), end.Day(), 0, 0, 0, 0, time.UTC).AddDate(0, 0, 1)
		usd, ferr := openAIBilledUSD(ctx, adminKey, us, ue)
		if ferr != nil {
			a.log.Warn("读取 OpenAI 账单失败", "err", ferr.Error())
			return core.NewError(http.StatusBadGateway, core.CodeUpstreamError, "Could not read the openai bill: "+truncate(ferr.Error(), 200))
		}
		billed, source = usd*cfg.General.USDToCNY, "openai_costs_api"
	}

	rows, _, err := rs.DailySpend(r.Context(), core.DailyQuery{
		Kind: core.DailyEntity, StartDay: startS, EndDay: endS, GroupBy: []string{"day", "provider"},
		Page: core.Page{Limit: 1000},
	})
	if err != nil {
		return err
	}
	captured := 0.0
	days := []any{}
	for _, row := range rows {
		if strings.ToLower(row.Provider) != provider {
			continue
		}
		captured += row.Spend
		days = append(days, map[string]any{"date": row.Day, "captured_spend": row.Spend, "requests": row.Requests})
	}
	out := map[string]any{
		"provider": provider, "start_date": startS, "end_date": endS, "currency": "CNY",
		"captured_spend": captured, "billed_spend": billed, "bill_source": source,
		"capture_rate": nil, "threshold": threshold, "upper_threshold": upper,
		"below_threshold": false, "above_threshold": false, "days": days,
		"timezone": cfg.Server.Timezone,
	}
	if billed > 0 {
		rate := captured / billed
		out["capture_rate"] = rate
		out["below_threshold"], out["above_threshold"] = rate < threshold, rate > upper
	}
	writeJSON(w, 200, out)
	return nil
}
