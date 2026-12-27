// Command export collects every available feed, groups indicators by
// corroboration, and writes an export that only contains what you are actually
// allowed to publish.
//
//	go run ./examples/export -use=internal      > everything.json
//	go run ./examples/export -use=redistribute  > safe-to-publish.json
//
// Run both and diff them. The gap is the part most tooling ships by accident.
package main

import (
	"context"
	"encoding/csv"
	"encoding/json"
	"flag"
	"fmt"
	"math"
	"net/http"
	"os"
	"sort"
	"sync"
	"time"

	sluice "github.com/dboudreau00/sluice"
)

func main() {
	var (
		useFlag   = flag.String("use", "internal", "internal, commercial, or redistribute")
		format    = flag.String("format", "json", "json or csv")
		minScore  = flag.Int("min-score", 0, "drop indicators scoring below this")
		permitAsk = flag.Bool("permit-ask", false,
			"include feeds whose terms are conditional (only if you have asked and been told yes)")
	)
	flag.Parse()

	use := map[string]sluice.Use{
		"internal": sluice.UseInternal, "commercial": sluice.UseCommercial,
		"redistribute": sluice.UseRedistribute,
	}[*useFlag]

	gate := sluice.NewGate(use)
	if *permitAsk {
		gate.PermitAsk()
	}

	creds := sluice.Credentials{
		AbuseCh:   os.Getenv("ABUSECH_AUTH_KEY"),
		PhishTank: os.Getenv("PHISHTANK_APP_KEY"),
		AnyRun:    os.Getenv("ANYRUN_API_KEY"),
	}
	ua := os.Getenv("SLUICE_USER_AGENT")
	if ua == "" {
		fmt.Fprintln(os.Stderr,
			"warning: set SLUICE_USER_AGENT with a contact address. Some providers rate limit generic agents.")
	}

	registry := sluice.NewRegistry(creds, sluice.WithUserAgent(ua))

	// Only fetch feeds you are permitted to use for this purpose. Filtering
	// after the fact still means you downloaded and stored data you had no
	// licence to hold.
	feeds := registry.Permitted(gate)
	if len(feeds) == 0 {
		fmt.Fprintf(os.Stderr, "no feeds permit %s with the credentials provided\n", use)
		os.Exit(1)
	}
	fmt.Fprintf(os.Stderr, "collecting %d of %d feeds permitted for %s\n",
		len(feeds), len(registry.All()), use)

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Minute)
	defer cancel()
	client := &http.Client{Timeout: 90 * time.Second}

	var (
		mu  sync.Mutex
		all []sluice.Observation
		wg  sync.WaitGroup
	)
	for _, f := range feeds {
		wg.Add(1)
		go func(f sluice.Feed) {
			defer wg.Done()
			d := f.Descriptor()
			start := time.Now()
			obs, err := f.Fetch(ctx, client)
			if err != nil {
				fmt.Fprintf(os.Stderr, "  %-14s failed: %v\n", d.Slug, err)
				return
			}
			fmt.Fprintf(os.Stderr, "  %-14s %6d observations in %s\n",
				d.Slug, len(obs), time.Since(start).Round(time.Millisecond))
			mu.Lock()
			all = append(all, obs...)
			mu.Unlock()
		}(f)
	}
	wg.Wait()

	now := time.Now().UTC()
	live := all[:0]
	for _, o := range all {
		if !o.Expired(now) {
			live = append(live, o)
		}
	}

	groups := sluice.GroupByKey(live)
	cleared, blocked := gate.FilterMerged(groups)
	fmt.Fprintf(os.Stderr, "%d indicators, %d cleared for %s, %d withheld\n",
		len(groups), len(cleared), use, len(blocked))

	rows := make([]row, 0, len(cleared))
	for key, lic := range cleared {
		obs := groups[key]
		r := summarise(obs, lic, now)
		if r.Score >= *minScore {
			rows = append(rows, r)
		}
	}
	sort.Slice(rows, func(i, j int) bool {
		if rows[i].Score != rows[j].Score {
			return rows[i].Score > rows[j].Score
		}
		return rows[i].Value < rows[j].Value
	})

	attributions := sluice.Attributions(live)
	if *format == "csv" {
		writeCSV(rows, attributions, use)
	} else {
		json.NewEncoder(os.Stdout).Encode(map[string]any{
			"generated_at": now,
			"intended_use": use.String(),
			"attribution":  attributions,
			"indicators":   rows,
		})
	}
}

type row struct {
	Type     string   `json:"type"`
	Value    string   `json:"value"`
	Score    int      `json:"score"`
	Sources  []string `json:"sources"`
	Family   string   `json:"family,omitempty"`
	Threat   string   `json:"threat,omitempty"`
	LastSeen string   `json:"last_seen"`
}

// summarise scores an indicator by independent corroboration, decayed by age.
//
// Three feeds agreeing is worth far more than one feed repeating itself, and a
// month-old sighting is worth less than this morning's. Half-life is 7 days.
func summarise(obs []sluice.Observation, lic sluice.Licence, now time.Time) row {
	sources := map[string]bool{}
	families := map[string]int{}
	threats := map[string]int{}
	var newest time.Time

	for _, o := range obs {
		sources[o.Source] = true
		if o.MalwareFamily != "" {
			families[o.MalwareFamily]++
		}
		if o.ThreatType != "" {
			threats[o.ThreatType]++
		}
		if o.SeenAt.After(newest) {
			newest = o.SeenAt
		}
	}

	ageDays := now.Sub(newest).Hours() / 24
	score := float64(len(sources)) * 28 * math.Exp(-ageDays/7)

	return row{
		Type:     string(obs[0].Type),
		Value:    obs[0].Value,
		Score:    int(math.Min(100, math.Round(score))),
		Sources:  sortedKeys(sources),
		Family:   topKey(families),
		Threat:   topKey(threats),
		LastSeen: newest.Format(time.RFC3339),
	}
}

func writeCSV(rows []row, attributions []string, use sluice.Use) {
	// The attribution block goes in the file, not the documentation. Several
	// providers require credit and nobody reads a separate NOTICE.
	fmt.Printf("# generated %s for %s\n", time.Now().UTC().Format(time.RFC3339), use)
	for _, a := range attributions {
		fmt.Printf("# %s\n", a)
	}

	w := csv.NewWriter(os.Stdout)
	defer w.Flush()
	w.Write([]string{"type", "value", "score", "sources", "family", "threat", "last_seen"})
	for _, r := range rows {
		w.Write([]string{r.Type, r.Value, fmt.Sprint(r.Score),
			joinPipe(r.Sources), r.Family, r.Threat, r.LastSeen})
	}
}

func sortedKeys(m map[string]bool) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

func topKey(m map[string]int) string {
	best, n := "", 0
	for k, v := range m {
		if v > n || (v == n && k < best) {
			best, n = k, v
		}
	}
	return best
}

func joinPipe(s []string) string {
	out := ""
	for i, v := range s {
		if i > 0 {
			out += "|"
		}
		out += v
	}
	return out
}
