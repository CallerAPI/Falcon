// Command falcon is CallerAPI Falcon: a local SIP risk engine with STIR/SHAKEN
// verification, telecom IP intel, operator lists, and a dashboard, in one
// binary next to the switch.
package main

import (
	"context"
	"crypto/rand"
	"crypto/x509"
	"encoding/hex"
	"fmt"
	"io/fs"
	"log"
	"net"
	"net/http"
	"net/netip"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/callerapi/falcon/internal/alerts"
	"github.com/callerapi/falcon/internal/bridge"
	"github.com/callerapi/falcon/internal/compliance"
	"github.com/callerapi/falcon/internal/config"
	"github.com/callerapi/falcon/internal/demo"
	"github.com/callerapi/falcon/internal/export"
	"github.com/callerapi/falcon/internal/feed"
	"github.com/callerapi/falcon/internal/fleet"
	"github.com/callerapi/falcon/internal/httpapi"
	"github.com/callerapi/falcon/internal/identity"
	"github.com/callerapi/falcon/internal/ipintel"
	"github.com/callerapi/falcon/internal/numbercheck"
	"github.com/callerapi/falcon/internal/passive"
	"github.com/callerapi/falcon/internal/reputation"
	"github.com/callerapi/falcon/internal/risk"
	"github.com/callerapi/falcon/internal/score"
	"github.com/callerapi/falcon/internal/shaken"
	"github.com/callerapi/falcon/internal/sipserver"
	"github.com/callerapi/falcon/internal/store"
	"github.com/callerapi/falcon/internal/update"
	"github.com/callerapi/falcon/internal/voice"
)

// version is set with -ldflags "-X main.version=1.2.3".
var version = "dev"

func main() {
	if len(os.Args) > 1 && os.Args[1] == "demo" {
		if err := demo.Main(os.Args[2:]); err != nil {
			log.Fatalf("falcon demo: %v", err)
		}
		return
	}
	if len(os.Args) > 1 && os.Args[1] == "cdr" {
		if err := cdrMain(os.Args[2:], os.Stdout); err != nil {
			fmt.Fprintf(os.Stderr, "falcon cdr: %v\n", err)
			os.Exit(1)
		}
		return
	}
	httpapi.Version = version
	cfg := config.Load()
	if err := cfg.Validate(); err != nil {
		log.Fatalf("falcon: %v", err)
	}
	if err := cfg.CheckFleetToken(); err != nil {
		log.Fatalf("falcon: fleet: %v", err)
	}
	if cfg.FleetHub && cfg.FleetURL != "" {
		log.Printf("falcon fleet: this process is the hub, so FALCON_FLEET_URL is ignored")
		cfg.FleetURL = ""
	}
	if cfg.Demo {
		if err := prepareDemo(&cfg); err != nil {
			log.Fatalf("falcon demo: %v", err)
		}
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	db, err := store.OpenSQLite(cfg.DBPath)
	if err != nil {
		log.Fatalf("falcon store: %v", err)
	}
	defer db.Close()

	installID, err := ensureInstallID(ctx, db, cfg.InstallID)
	if err != nil {
		log.Fatalf("falcon install id: %v", err)
	}

	engine := score.NewEngine(
		score.Thresholds{Flag: cfg.FlagScore, Challenge: cfg.ChallengeScore, Reject: cfg.RejectScore},
		score.Limits{Window: cfg.VelocityWindow, IP: cfg.VelocityIP, From: cfg.VelocityFrom, Scan: cfg.VelocityScan, Fanout: cfg.FanoutPerHour, SequentialN: cfg.SequentialN},
	)

	var spam *feed.Spam
	if cfg.FeedEnabled() {
		spam = feed.NewSpam(cfg.CallerAPIBase, cfg.CallerAPIKey, cfg.FeedRefresh)
		go spam.Run(ctx)
	} else if cfg.Demo && cfg.DemoProfile == demo.ProfilePaid {
		spam = feed.NewSpam("", "demo", cfg.FeedRefresh)
		if nums, err := demo.SpamDIDs(cfg.DemoDir); err == nil {
			spam.LoadNumbers(nums)
		}
	}
	var live *feed.Live
	if cfg.FirewallEnabled() || cfg.BCIDEnabled() {
		live = &feed.Live{BaseURL: cfg.CallerAPIBase, APIKey: cfg.CallerAPIKey}
	}
	var ipTable *ipintel.Table
	if cfg.IPIntelEnabled() {
		ipTable = ipintel.New(cfg.IPIntelFile, cfg.IPIntelSource(), cfg.CallerAPIKey, cfg.IPIntelRefresh)
		go ipTable.Run(ctx)
	}
	var trust *shaken.TrustStore
	var verifier *shaken.Verifier
	if cfg.Shaken {
		trust = shaken.NewTrustStore(cfg.ShakenCAURL, cfg.ShakenCAFile, cfg.ShakenCRLURL)
		trust.ListPolicy = shaken.ListPolicy{Verify: cfg.ShakenVerifyList, PinSPKI: cfg.ShakenPAPin}
		if cfg.ShakenPARootFile != "" {
			pemBytes, err := os.ReadFile(cfg.ShakenPARootFile)
			if err != nil {
				log.Fatalf("falcon shaken: FALCON_SHAKEN_PA_ROOT_FILE: %v", err)
			}
			pool := x509.NewCertPool()
			if !pool.AppendCertsFromPEM(pemBytes) {
				log.Fatalf("falcon shaken: FALCON_SHAKEN_PA_ROOT_FILE holds no certificates")
			}
			trust.ListPolicy.Roots = pool
		}
		if !cfg.ShakenVerifyList {
			log.Printf("falcon shaken: WARNING FALCON_SHAKEN_VERIFY_LIST=false, the STI-PA CA list signature is not checked")
		}
		go trust.Run(ctx)
		opts := shaken.DefaultOptions()
		opts.Budget = cfg.ShakenBudget
		opts.AllowHTTP = cfg.ShakenAllowHTTP
		if opts.AllowHTTP {
			log.Printf("falcon: FALCON_SHAKEN_ALLOW_HTTP is on. Plain http x5u is accepted. Lab use only.")
		}
		verifier = shaken.New(trust, opts)
	}

	webFS, err := fs.Sub(httpapi.WebFS(), "web")
	if err != nil {
		log.Fatalf("falcon web: %v", err)
	}

	api := &httpapi.Server{
		Cfg:         cfg,
		Engine:      engine,
		Store:       db,
		Feed:        spam,
		Live:        live,
		IPIntel:     ipTable,
		Verifier:    verifier,
		Trust:       trust,
		Web:         webFS,
		InstallID:   installID,
		NumberCheck: numbercheck.New(cfg.CallerAPIBase, cfg.CallerAPIKey),
	}
	if err := api.Init(ctx); err != nil {
		log.Fatalf("falcon rules: %v", err)
	}
	if err := api.LoadThresholds(ctx); err != nil {
		log.Fatalf("falcon settings: %v", err)
	}

	q := &export.Queue{
		Store: db,
		S3: &export.S3{
			Endpoint:  cfg.S3Endpoint,
			Bucket:    cfg.S3Bucket,
			Region:    cfg.S3Region,
			AccessKey: cfg.S3AccessKey,
			SecretKey: cfg.S3SecretKey,
			Prefix:    cfg.S3Prefix + "/" + installID,
		},
		CallerAPIReady: api.Sharing,
		CleanEvery:     cfg.ShareCleanEvery,
	}
	installKey, err := identity.Load(ctx, db, installID)
	if err != nil {
		log.Fatalf("falcon identity: %v", err)
	}
	if cfg.Share {
		api.Risk.Numbers = &risk.Numbers{Inbound: api.Inbound}
		q.Flagged = api.FlaggedNumbers
		hmacKey, err := ensureSecret(ctx, db, "share_hmac_key")
		if err != nil {
			log.Fatalf("falcon share key: %v", err)
		}
		q.CallerAPI = &export.CallerAPI{
			BaseURL:   cfg.CallerAPIBase,
			APIKey:    cfg.CallerAPIKey,
			InstallID: installID,
			Version:   version,
			HMACKey:   hmacKey,
			Key:       installKey,
		}
	}
	// The network feed is the return for installs that share or pay.
	if cfg.Reputation && (cfg.Share || cfg.CallerAPIKey != "") {
		api.Reputation = &reputation.Table{
			BaseURL: cfg.CallerAPIBase,
			Key:     installKey,
			APIKey:  cfg.CallerAPIKey,
			Refresh: cfg.ReputationRefresh,
			Enabled: func(ctx context.Context) bool { return api.Sharing(ctx) || cfg.CallerAPIKey != "" },
		}
		go api.Reputation.Run(ctx)
	}
	switch cfg.VoiceProvider {
	case "", "off":
	case "openai":
		if cfg.VoiceSTTAPIKey == "" && cfg.VoiceChatAPIKey == "" {
			log.Printf("falcon voice: FALCON_VOICE_PROVIDER=openai with no API key; a local server may not need one")
		}
		api.VoiceProvider = &voice.OpenAICompat{
			STTBaseURL: cfg.VoiceSTTBaseURL, STTAPIKey: cfg.VoiceSTTAPIKey, STTModel: cfg.VoiceSTTModel,
			ChatBaseURL: cfg.VoiceChatBaseURL, ChatAPIKey: cfg.VoiceChatAPIKey, ChatModel: cfg.VoiceChatModel,
		}
	case "callerapi":
		if cfg.CallerAPIKey == "" {
			log.Fatalf("falcon voice: FALCON_VOICE_PROVIDER=callerapi needs CALLERAPI_API_KEY")
		}
		api.VoiceProvider = &voice.CallerAPI{BaseURL: cfg.CallerAPIBase, APIKey: cfg.CallerAPIKey}
	default:
		log.Fatalf("falcon voice: unknown FALCON_VOICE_PROVIDER %q (off, openai, callerapi)", cfg.VoiceProvider)
	}
	api.VoiceReport = cfg.VoiceReport
	switch cfg.AssistantProvider {
	case "", "off":
	case "openai":
		api.Assistant = httpapi.AssistantConfig{Provider: "openai", BaseURL: cfg.AssistantBaseURL, APIKey: cfg.AssistantAPIKey, Model: cfg.AssistantModel}
	case "callerapi":
		if cfg.CallerAPIKey == "" {
			log.Fatalf("falcon assistant: FALCON_ASSISTANT_PROVIDER=callerapi needs CALLERAPI_API_KEY")
		}
		api.Assistant = httpapi.AssistantConfig{Provider: "callerapi", Model: "callerapi", CallerAPIBase: cfg.CallerAPIBase, CallerAPIKey: cfg.CallerAPIKey}
	default:
		log.Fatalf("falcon assistant: unknown FALCON_ASSISTANT_PROVIDER %q (off, openai, callerapi)", cfg.AssistantProvider)
	}
	api.Sampler = &voice.Sampler{
		Store:   db,
		Budget:  voice.Budget{PerHour: cfg.VoiceSamplesPerHour, PerCustomerPerHour: cfg.VoiceSamplesPerCust, ClipSeconds: cfg.VoiceClipSeconds},
		Enabled: api.VoiceProvider != nil || cfg.VoiceSampleWithoutAI,
	}
	if api.VoiceProvider != nil {
		log.Printf("falcon voice: provider %s, up to %d clips/hour, %d per customer, %d seconds each. Transcripts stay in %s.", api.VoiceProvider.Name(), cfg.VoiceSamplesPerHour, cfg.VoiceSamplesPerCust, cfg.VoiceClipSeconds, cfg.DBPath)
	} else if api.Sampler.Enabled {
		log.Printf("falcon voice: no provider; clips are still analysed on this host for repeat recordings and one-way monologues")
	}

	api.Alerts = &alerts.Watcher{Sources: alerts.Sources{
		Store:      db,
		Thresholds: api.AlertThresholds,
		TrustAge: func() (time.Duration, bool) {
			if trust == nil || !trust.Enabled() {
				return 0, false
			}
			st := trust.Status()
			if st.RootsAt.IsZero() {
				return 0, false
			}
			return time.Since(st.RootsAt), true
		},
		Version:   version,
		InstallID: installID,
	}}
	go api.Alerts.Run(ctx)
	go api.WatchRisk(ctx, time.Minute)
	if cfg.PassiveListen != "" {
		startPassive(ctx, cfg, api)
	}
	if cfg.FCC {
		api.Compliance = newAutopilot(cfg, db, api, installKey)
		go api.Compliance.Run(ctx)
		log.Printf("falcon fcc: autopilot in %s mode, list from %s", api.FCCMode(ctx), api.Compliance.SourceName)
	}
	if api.Mode(ctx) == config.ModeMonitor {
		log.Printf("falcon mode: monitor. Decisions are recorded. The switch is told to continue.")
	}
	if cfg.FleetURL != "" {
		cache := fleet.NewCache(2 * cfg.FleetInterval)
		api.Fleet = cache
		go (&fleet.Member{
			URL: cfg.FleetURL, Token: cfg.FleetToken, InstallID: installID,
			Interval: cfg.FleetInterval, Store: db, Cache: cache, Reload: api.ReloadRules,
		}).Run(ctx)
		log.Printf("falcon fleet: member of %s", cfg.FleetURL)
	}
	if cfg.FleetHub {
		log.Printf("falcon fleet: hub on /v1/fleet")
	}
	if cfg.UpdateCheck {
		go (&update.Checker{
			Version: version, Interval: cfg.UpdateInterval, Alerts: api.Alerts, Store: db,
			OnStatus: api.SetRelease,
		}).Run(ctx)
	}
	logSharing(api)
	// The port comes first. A second Falcon on this database ends here, before
	// it can change what the running one noted about sharing.
	ln, err := net.Listen("tcp", cfg.Listen)
	if err != nil {
		log.Fatalf("falcon http: %v", err)
	}
	if err := q.Start(ctx); err != nil {
		log.Fatalf("falcon export: %v", err)
	}
	go store.Janitor(ctx, db, api.Retention)

	if err := cfg.CheckToken(); err != nil {
		log.Fatalf("falcon: %v", err)
	}
	if cfg.Token == "" {
		log.Printf("falcon: FALCON_TOKEN is empty. Switch API is open on %s.", cfg.Listen)
	}
	if cfg.MaxBody > 0 {
		httpapi.MaxBody = cfg.MaxBody
	}

	srv := &http.Server{
		Addr:              cfg.Listen,
		Handler:           api.Handler(),
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       30 * time.Second,
		IdleTimeout:       120 * time.Second,
		// No WriteTimeout: /v1/stream holds a response open on purpose.
		MaxHeaderBytes: 64 * 1024,
	}
	go func() {
		log.Printf("Falcon %s listening on %s (profile=%s, dashboard /, screen POST /v1/screen, shaken=%v ipintel=%v)", version, cfg.Listen, cfg.Profile, cfg.Shaken, cfg.IPIntelEnabled())
		if err := srv.Serve(ln); err != nil && err != http.ErrServerClosed {
			log.Fatalf("falcon http: %v", err)
		}
	}()

	sipDone := make(chan struct{})
	if cfg.SIPEnabled() {
		startSIP(ctx, cfg, api, db, sipDone)
	} else {
		close(sipDone)
	}

	<-ctx.Done()
	shutdown, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_ = srv.Shutdown(shutdown)
	// The bridge hangs up its calls on both legs before the process exits. The
	// redirect server answers the calls that it still screens, which can take
	// all of SIPTimeout.
	select {
	case <-sipDone:
	case <-time.After(max(10*time.Second, cfg.SIPTimeout+time.Second)):
	}
}

// startPassive listens for copies of the switch's SIP. It never answers.
func startPassive(ctx context.Context, cfg config.Config, api *httpapi.Server) {
	sw, err := sipserver.ParsePeers(cfg.PassiveSwitch)
	if err != nil {
		log.Fatalf("falcon passive: FALCON_PASSIVE_SWITCH: %v", err)
	}
	peers, err := sipserver.ParsePeers(cfg.PassivePeers)
	if err != nil {
		log.Fatalf("falcon passive: FALCON_PASSIVE_PEERS: %v", err)
	}
	t := passive.NewTracker(sw, api.Risk.Add)
	t.Listed, t.Trap = api.ListedNumber, api.TrapNumber
	api.Passive = &passive.Listener{Addr: cfg.PassiveListen, Peers: peers, Key: cfg.PassiveKey, Tracker: t}
	go func() {
		log.Printf("falcon passive: listening for HEP3 on %s, switch %s. Calls never wait for this.", cfg.PassiveListen, cfg.PassiveSwitch)
		if err := api.Passive.Serve(ctx); err != nil {
			log.Fatalf("falcon passive: %v", err)
		}
	}()
}

// startSIP binds the SIP listener: a redirect server, or the bridge that
// carries suspicious calls with their audio. A non-loopback listen with no
// peer allowlist is refused: SIP has no token, so the allowlist is the
// only gate.
func startSIP(ctx context.Context, cfg config.Config, api *httpapi.Server, db *store.SQLite, done chan struct{}) {
	peers, err := sipserver.ParsePeers(cfg.SIPPeers)
	if err != nil {
		log.Fatalf("falcon sip: FALCON_SIP_PEERS: %v", err)
	}
	if len(peers) == 0 && !cfg.SIPListensOnLoopback() {
		log.Fatalf("falcon sip: FALCON_SIP_LISTEN=%s is not loopback and FALCON_SIP_PEERS is empty. List the switch IPs or CIDRs that may send INVITEs.", cfg.SIPListen)
	}
	if cfg.BridgeEnabled() {
		startBridge(ctx, cfg, api, db, peers, done)
		return
	}
	sip, err := sipserver.New(sipserver.Config{
		Listen:       cfg.SIPListen,
		Peers:        peers,
		RedirectHost: cfg.SIPRedirectHost,
		Timeout:      cfg.SIPTimeout,
		Version:      version,
	}, api)
	if err != nil {
		log.Fatalf("falcon sip: %v", err)
	}
	go func() {
		log.Printf("falcon sip redirect listening on %s (udp+tcp, peers=%d, 302 continue / 603 reject)", cfg.SIPListen, len(peers))
		_ = sip.Serve(ctx)
		close(done)
	}()
}

// startBridge runs the SIP bridge. Recordings land in their own folder.
func startBridge(ctx context.Context, cfg config.Config, api *httpapi.Server, db *store.SQLite, peers []netip.Prefix, done chan struct{}) {
	dir := cfg.RecordingsPath()
	if err := os.MkdirAll(dir, 0o750); err != nil {
		log.Printf("falcon bridge: recordings off, cannot create %s: %v", dir, err)
		dir = ""
	}
	br, err := bridge.New(bridge.Config{
		Listen: cfg.SIPListen, Peers: peers, MediaIP: cfg.MediaIP,
		RTPPortMin: cfg.RTPPortMin, RTPPortMax: cfg.RTPPortMax,
		MaxCalls: cfg.BridgeMaxCalls, MaxDuration: cfg.BridgeMaxDuration, RTPTimeout: cfg.RTPTimeout,
		ScreenTimeout: cfg.SIPTimeout, RecordingsDir: dir, RecordMax: cfg.RecordMaxSeconds,
		FASHold: cfg.FASHold, FASMaxRingback: cfg.FASMaxRingback, PassStatus: 503,
		Direction: cfg.SIPDirection, Version: version, InstallID: api.InstallID,
	}, api, api, api, db)
	if err != nil {
		log.Fatalf("falcon bridge: %v", err)
	}
	api.Media = br
	carry := "503 pass / bridge suspicious calls"
	if api.CarryAll(ctx) {
		carry = "carries every call that is not a hard block"
	}
	go func() {
		defer close(done)
		log.Printf("falcon sip bridge listening on %s (udp+tcp, peers=%d, rtp %d-%d, %s, direction %s, recordings %s, fas %s)",
			cfg.SIPListen, len(peers), cfg.RTPPortMin, cfg.RTPPortMax, carry, cfg.SIPDirection, dir, api.FASMode(ctx))
		_ = br.Serve(ctx)
	}()
}

// logSharing prints the telemetry state on every boot so nobody learns
// about it from a network capture.
func logSharing(api *httpapi.Server) {
	if api.Cfg.Demo {
		log.Printf("falcon telemetry: off in demo mode. Demo calls are synthetic and never leave this host.")
		return
	}
	if !api.Cfg.Share {
		log.Printf("falcon telemetry: off (FALCON_SHARE=false)")
		return
	}
	log.Printf("falcon telemetry: on. Redacted screening events go to %s every 30s, and the bad calling numbers of customers and carrier trunks at act, or at review for five minutes, once an hour. Called numbers, forwarding numbers, the PASSporT, SDP, recordings, transcripts, and customer names and scores never leave this host. Opt out with FALCON_SHARE=false.", api.Cfg.CallerAPIBase+export.Endpoint)
}

// ensureSecret returns a stored random secret, creating it on first use.
func ensureSecret(ctx context.Context, db store.Store, key string) ([]byte, error) {
	existing, err := db.KVGet(ctx, key)
	if err != nil {
		return nil, err
	}
	if existing != "" {
		return hex.DecodeString(existing)
	}
	var b [32]byte
	if _, err := rand.Read(b[:]); err != nil {
		return nil, err
	}
	return b[:], db.KVSet(ctx, key, hex.EncodeToString(b[:]))
}

// newAutopilot wires the FCC autopilot. The list comes from FALCON_FCC_FILE,
// or from CallerAPI when the install shares telemetry or carries a key.
func newAutopilot(cfg config.Config, db store.Store, api *httpapi.Server, key *identity.Key) *compliance.Autopilot {
	a := &compliance.Autopilot{Store: db, Mode: api.FCCMode, Reload: api.ReloadRules, Refresh: cfg.FCCRefresh, SourceName: "none"}
	if api.Alerts != nil {
		a.Alert = api.Alerts.FireNow
	}
	switch {
	case cfg.FCCFile != "":
		a.Source, a.SourceName = compliance.File{Path: cfg.FCCFile}, "file"
	case cfg.CallerAPIBase != "" && (cfg.Share || cfg.CallerAPIKey != ""):
		a.Source, a.SourceName = &compliance.Source{BaseURL: cfg.CallerAPIBase, Key: key, APIKey: cfg.CallerAPIKey}, "callerapi"
	}
	return a
}

func prepareDemo(cfg *config.Config) error {
	// Synthetic calls must never reach the network feed or signer reputation.
	cfg.Share = false
	dir := demo.Dir(cfg.DemoDir)
	cfg.DemoDir = dir
	profile, err := demo.Normalize(cfg.DemoProfile)
	if err != nil {
		profile = demo.ProfileFree
	}
	cfg.DemoProfile = profile
	if _, err := os.Stat(demo.DBPath(dir, profile)); err != nil {
		log.Printf("falcon demo: seeding %s", dir)
		if err := demo.Seed(dir); err != nil {
			return err
		}
	}
	if cfg.IPIntelFile == "" {
		cfg.IPIntelFile = demo.IntelPath(dir, profile)
	}
	if cfg.RecordingsDir == "" {
		cfg.RecordingsDir = demo.RecordingsDir(dir)
	}
	if _, err := os.Stat(cfg.DBPath); err != nil {
		if _, err := demo.Swap(dir, cfg.DBPath, profile); err != nil {
			return err
		}
	}
	return nil
}

func ensureInstallID(ctx context.Context, db store.Store, configured string) (string, error) {
	if configured != "" {
		return configured, db.KVSet(ctx, "install_id", configured)
	}
	existing, err := db.KVGet(ctx, "install_id")
	if err != nil {
		return "", err
	}
	if existing != "" {
		return existing, nil
	}
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	id := hex.EncodeToString(b[:])
	return id, db.KVSet(ctx, "install_id", id)
}
