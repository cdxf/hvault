package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/hvault/hvault/internal/client"
	"github.com/hvault/hvault/internal/config"
	"github.com/hvault/hvault/internal/handoff"
	"github.com/hvault/hvault/internal/mcp"
	"github.com/hvault/hvault/internal/skills"
	"github.com/hvault/hvault/internal/store"
	"github.com/hvault/hvault/internal/upgrade"
	"github.com/hvault/hvault/internal/version"
)

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

func run(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		printUsage(stderr)
		return 1
	}

	cmd := args[0]
	if cmd == "-h" || cmd == "--help" || cmd == "help" {
		printUsage(stdout)
		return 0
	}
	if cmd == "version" || cmd == "--version" || cmd == "-v" {
		fmt.Fprintf(stdout, "hvault %s (%s/%s)\n", version.Version, runtime.GOOS, runtime.GOARCH)
		return 0
	}

	// Clean up any leftover .old binary from a previous Windows self-upgrade.
	if exePath, err := os.Executable(); err == nil {
		upgrade.CleanupOldBinary(exePath)
	}

	cfg, err := config.Load()
	if err != nil {
		fmt.Fprintf(stderr, "error loading config: %v\n", err)
		return 1
	}

	workDir, err := os.Getwd()
	if err != nil {
		fmt.Fprintf(stderr, "error resolving working directory: %v\n", err)
		return 1
	}

	ctx := context.Background()
	api := client.New(cfg.APIURL, cfg.Token)

	// Throttled daily auto-upgrade (skipped for mcp, upgrade, and temporary `go run` binaries).
	if cmd != "mcp" && cmd != "upgrade" {
		maybeRunAutoUpgrade(ctx, cfg.APIURL, stderr)
	}

	switch cmd {
	case "login":
		return runLogin(ctx, api, cfg, args[1:], stdout, stderr)
	case "whoami":
		return runWhoami(ctx, api, args[1:], stdout, stderr)
	case "upgrade":
		return runUpgrade(ctx, cfg, args[1:], stdout, stderr)
	case "install-skill":
		return runInstallSkill(workDir, args[1:], stdout, stderr)
	case "mcp":
		return runMCP(ctx, api, cfg, workDir, args[1:], os.Stdin, stdout, stderr)
	case "create":
		return runCreate(ctx, api, cfg, workDir, args[1:], stdout, stderr)
	case "push":
		return runPush(ctx, api, cfg, workDir, args[1:], stdout, stderr)
	case "pop":
		return runPop(ctx, api, workDir, args[1:], stdout, stderr)
	case "list":
		return runList(ctx, api, args[1:], stdout, stderr)
	case "upload":
		return runUpload(ctx, api, workDir, args[1:], stdout, stderr)
	case "files":
		return runFiles(ctx, api, args[1:], stdout, stderr)
	case "download":
		return runDownload(ctx, api, workDir, args[1:], stdout, stderr)
	case "rm":
		return runDeleteFile(ctx, api, args[1:], stdout, stderr)
	default:
		fmt.Fprintf(stderr, "unknown command %q\n\n", cmd)
		printUsage(stderr)
		return 1
	}
}

func runLogin(ctx context.Context, api *client.Client, cfg config.Config, args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("login", flag.ContinueOnError)
	fs.SetOutput(stderr)
	apiURLFlag := fs.String("api-url", cfg.APIURL, "hvault API base URL")
	noSkill := fs.Bool("no-skill", false, "skip automatic skill installation for detected AI coding tools")
	if err := fs.Parse(args); err != nil {
		return 1
	}
	if *apiURLFlag != "" {
		api = client.New(*apiURLFlag, "")
		cfg.APIURL = *apiURLFlag
	}

	sess, err := api.CreateAuthSession(ctx)
	if err != nil {
		fmt.Fprintf(stderr, "error starting login session: %v\n", err)
		return 1
	}

	fmt.Fprintln(stdout, "Open this URL in your browser to sign in or register with Google:")
	fmt.Fprintf(stdout, "\n  %s\n\n", sess.LoginURL)
	fmt.Fprintln(stdout, "Waiting for browser authentication...")

	ticker := time.NewTicker(2 * time.Second)
	defer ticker.Stop()

	for {
		if time.Now().After(sess.ExpiresAt) {
			fmt.Fprintln(stderr, "error: login session expired; please run 'hvault login' again")
			return 1
		}
		select {
		case <-ctx.Done():
			fmt.Fprintln(stderr, "login cancelled")
			return 1
		case <-ticker.C:
			res, err := api.PollAuthSession(ctx, sess.SessionID, sess.PollSecret)
			if err != nil {
				fmt.Fprintf(stderr, "error: %v\n", err)
				return 1
			}
			if res.Status == "completed" && res.Token != "" {
				cfg.Token = res.Token
				if res.User != nil {
					cfg.Email = res.User.Email
				}
				savedPath, err := config.Save(cfg)
				if err != nil {
					fmt.Fprintf(stderr, "error saving local credentials: %v\n", err)
					return 1
				}
				if res.User != nil {
					fmt.Fprintf(stdout, "Signed in as %s (%s membership)\n", res.User.Email, res.User.MembershipTier)
				}
				fmt.Fprintf(stdout, "Credentials saved to %s\n", savedPath)
				if !*noSkill {
					autoInstallDetectedSkills(stdout, stderr)
				}
				return 0
			}
		}
	}
}

func autoInstallDetectedSkills(stdout, stderr io.Writer) {
	home, err := os.UserHomeDir()
	if err != nil {
		return
	}
	detected, _ := skills.Select(skills.Detect(home, nil), nil, false)
	if len(detected) == 0 {
		return
	}
	results, err := skills.Install(detected)
	if err != nil {
		fmt.Fprintf(stderr, "warning: could not install AI agent skills: %v\n", err)
		return
	}
	fmt.Fprintln(stdout, "\nInstalled hvault skill for detected AI coding tools:")
	for _, r := range results {
		fmt.Fprintf(stdout, "  - %-16s -> %s\n", r.Tool.Name, r.Path)
	}
}

func runInstallSkill(workDir string, args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("install-skill", flag.ContinueOnError)
	fs.SetOutput(stderr)
	toolsFlag := fs.String("tool", "", "comma-separated tool IDs to install for ("+strings.Join(skills.SupportedIDs(), ", ")+")")
	allFlag := fs.Bool("all", false, "install skill for all supported AI coding tools")
	localFlag := fs.Bool("local", false, "install skill into the current workspace (.agents/skills/hvault/SKILL.md)")
	dryRun := fs.Bool("dry-run", false, "detect tools and show target paths without writing files")
	if err := fs.Parse(args); err != nil {
		return 1
	}

	if *localFlag {
		if *dryRun {
			fmt.Fprintf(stdout, "[dry-run] Workspace -> %s\n", workDir+"/.agents/skills/hvault/SKILL.md")
			return 0
		}
		p, err := skills.InstallWorkspace(workDir)
		if err != nil {
			fmt.Fprintf(stderr, "error: %v\n", err)
			return 1
		}
		fmt.Fprintf(stdout, "Installed hvault workspace skill -> %s\n", p)
		return 0
	}

	home, err := os.UserHomeDir()
	if err != nil {
		fmt.Fprintf(stderr, "error resolving home directory: %v\n", err)
		return 1
	}

	allTools := skills.Detect(home, nil)
	var selectedIDs []string
	if strings.TrimSpace(*toolsFlag) != "" {
		selectedIDs = strings.Split(*toolsFlag, ",")
	}
	targets, err := skills.Select(allTools, selectedIDs, *allFlag)
	if err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return 1
	}

	if len(targets) == 0 {
		// Fallback to ~/.agents/skills/hvault/SKILL.md if nothing specific was detected.
		targets, _ = skills.Select(allTools, []string{"agents"}, false)
		fmt.Fprintln(stdout, "No specific AI coding tool detected; installing to shared ~/.agents/skills/hvault/SKILL.md.")
		fmt.Fprintf(stdout, "Tip: target a specific tool with: hvault install-skill --tool %s\n", strings.Join(skills.SupportedIDs(), ","))
	}

	if *dryRun {
		fmt.Fprintln(stdout, "Detected/selected targets (dry-run):")
		for _, t := range targets {
			reason := t.Reason
			if reason == "" {
				reason = "explicitly selected"
			}
			fmt.Fprintf(stdout, "  - %-32s -> %s (%s)\n", t.Name, t.SkillPath, reason)
		}
		return 0
	}

	results, err := skills.Install(targets)
	if err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return 1
	}
	fmt.Fprintln(stdout, "Installed hvault SKILL.md for:")
	for _, r := range results {
		fmt.Fprintf(stdout, "  - %-32s -> %s\n", r.Tool.Name, r.Path)
	}
	return 0
}

func runMCP(ctx context.Context, api *client.Client, cfg config.Config, workDir string, args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("mcp", flag.ContinueOnError)
	fs.SetOutput(stderr)
	if err := fs.Parse(args); err != nil {
		return 1
	}
	srv := mcp.New(api, cfg.Agent, workDir)
	if err := srv.ServeStdio(ctx, stdin, stdout); err != nil {
		fmt.Fprintf(stderr, "mcp server error: %v\n", err)
		return 1
	}
	return 0
}

func runWhoami(ctx context.Context, api *client.Client, args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("whoami", flag.ContinueOnError)
	fs.SetOutput(stderr)
	if err := fs.Parse(args); err != nil {
		return 1
	}
	if api.Token == "" {
		fmt.Fprintln(stderr, "error: not signed in (run 'hvault login' or scripts/login.sh)")
		return 1
	}

	me, err := api.Me(ctx)
	if err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return 1
	}
	if me.Email != "" {
		fmt.Fprintf(stdout, "Account:    %s (%s)\n", me.Email, me.Name)
	} else {
		fmt.Fprintf(stdout, "Workspace:  %s\n", me.OwnerID)
	}
	fmt.Fprintf(stdout, "Membership: %s (%s)\n", me.MembershipTier, me.MembershipStatus)
	if me.MembershipExpiresAt != nil {
		fmt.Fprintf(stdout, "Expires:    %s\n", me.MembershipExpiresAt.UTC().Format(time.RFC3339))
	}
	if me.ProjectLimit < 0 {
		fmt.Fprintf(stdout, "Projects:   %d / unlimited\n", me.ProjectCount)
	} else {
		fmt.Fprintf(stdout, "Projects:   %d / %d\n", me.ProjectCount, me.ProjectLimit)
	}
	if me.StorageLimitBytes > 0 {
		fmt.Fprintf(stdout, "Storage:    %s / %s\n", store.FormatBytes(me.StorageUsedBytes), store.FormatBytes(me.StorageLimitBytes))
	}
	if me.RetentionPolicy != "" {
		fmt.Fprintf(stdout, "Retention:  %s\n", me.RetentionPolicy)
	}
	return 0
}

func runCreate(ctx context.Context, api *client.Client, cfg config.Config, workDir string, args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("create", flag.ContinueOnError)
	fs.SetOutput(stderr)
	agent := fs.String("agent", cfg.Agent, "agent name to record in handoff.md")
	if err := fs.Parse(args); err != nil {
		return 1
	}
	if fs.NArg() != 1 {
		fmt.Fprintln(stderr, "usage: hvault create [--agent <name>] <project>")
		return 1
	}
	project := fs.Arg(0)
	if err := handoff.ValidateProjectName(project); err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return 1
	}
	if api.Token == "" {
		fmt.Fprintln(stderr, "error: HVAULT_TOKEN is not set (set HVAULT_TOKEN or configure ~/.hvault/config)")
		return 1
	}

	res, err := api.CreateProject(ctx, project, *agent)
	if err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return 1
	}

	localPath, err := client.WriteLocalHandoff(workDir, project, res.Markdown)
	if err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return 1
	}

	fmt.Fprintf(stdout, "Created project %q (v%d) -> %s\n", res.Name, res.LatestVersion, localPath)
	fmt.Fprintln(stdout, "Note: Do not store API keys, passwords, or secrets in handoff.md.")
	return 0
}

func runPush(ctx context.Context, api *client.Client, cfg config.Config, workDir string, args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("push", flag.ContinueOnError)
	fs.SetOutput(stderr)
	agent := fs.String("agent", cfg.Agent, "agent name to record on this snapshot")
	if err := fs.Parse(args); err != nil {
		return 1
	}
	if fs.NArg() != 1 {
		fmt.Fprintln(stderr, "usage: hvault push [--agent <name>] <project>")
		return 1
	}
	project := fs.Arg(0)
	if err := handoff.ValidateProjectName(project); err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return 1
	}
	if api.Token == "" {
		fmt.Fprintln(stderr, "error: HVAULT_TOKEN is not set (set HVAULT_TOKEN or configure ~/.hvault/config)")
		return 1
	}

	md, err := client.ReadLocalHandoff(workDir, project)
	if err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return 1
	}

	res, err := api.Push(ctx, project, md, *agent)
	if err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return 1
	}

	fmt.Fprintf(stdout, "Pushed %s -> v%d (%s)\n", project, res.Version, res.CreatedAt.UTC().Format(time.RFC3339))
	return 0
}

func runPop(ctx context.Context, api *client.Client, workDir string, args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("pop", flag.ContinueOnError)
	fs.SetOutput(stderr)
	versionFlag := fs.Int("version", -1, "fetch a specific snapshot version instead of latest")
	prevFlag := fs.Bool("prev", false, "fetch the previous snapshot version (latest - 1)")
	if err := fs.Parse(args); err != nil {
		return 1
	}
	if fs.NArg() != 1 {
		fmt.Fprintln(stderr, "usage: hvault pop [--prev | --version <n>] <project>")
		return 1
	}
	project := fs.Arg(0)
	if err := handoff.ValidateProjectName(project); err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return 1
	}
	if *prevFlag && *versionFlag >= 0 {
		fmt.Fprintln(stderr, "error: cannot combine --prev and --version")
		return 1
	}

	var versionPtr *int
	if *versionFlag >= 0 {
		v := *versionFlag
		versionPtr = &v
	}

	if api.Token == "" {
		fmt.Fprintln(stderr, "error: HVAULT_TOKEN is not set (set HVAULT_TOKEN or configure ~/.hvault/config)")
		return 1
	}

	var (
		res client.PopResult
		err error
	)
	if *prevFlag {
		res, err = api.PopPrevious(ctx, project)
	} else {
		res, err = api.Pop(ctx, project, versionPtr)
	}
	if err != nil {
		// Fall back to local cache only on transport errors when requesting latest.
		var apiErr *client.APIError
		if !errors.As(err, &apiErr) && versionPtr == nil && !*prevFlag {
			if cached, cacheErr := client.ReadLocalHandoff(workDir, project); cacheErr == nil {
				fmt.Fprintf(stderr, "warning: cloud API unreachable (%v); using local cache\n", err)
				_, _ = io.WriteString(stdout, cached)
				return 0
			}
		}
		fmt.Fprintf(stderr, "error: %v\n", err)
		return 1
	}

	if _, err := client.WriteLocalHandoff(workDir, project, res.Markdown); err != nil {
		fmt.Fprintf(stderr, "warning: failed to update local cache: %v\n", err)
	}

	_, _ = io.WriteString(stdout, res.Markdown)
	return 0
}

func runList(ctx context.Context, api *client.Client, args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("list", flag.ContinueOnError)
	fs.SetOutput(stderr)
	if err := fs.Parse(args); err != nil {
		return 1
	}
	if fs.NArg() != 0 {
		fmt.Fprintln(stderr, "usage: hvault list")
		return 1
	}
	if api.Token == "" {
		fmt.Fprintln(stderr, "error: HVAULT_TOKEN is not set (set HVAULT_TOKEN or configure ~/.hvault/config)")
		return 1
	}

	projects, err := api.ListProjects(ctx)
	if err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return 1
	}

	if len(projects) == 0 {
		fmt.Fprintln(stdout, "No projects found. Create one with: hvault create <project>")
		return 0
	}

	tw := tabwriter.NewWriter(stdout, 0, 4, 2, ' ', 0)
	fmt.Fprintln(tw, "PROJECT\tSTATUS\tVERSION\tLAST AGENT\tUPDATED")
	for _, p := range projects {
		agent := p.LastAgent
		if agent == "" {
			agent = "-"
		}
		fmt.Fprintf(tw, "%s\t%s\tv%d\t%s\t%s\n",
			p.Name,
			p.Status,
			p.LatestVersion,
			agent,
			p.UpdatedAt.UTC().Format(time.RFC3339),
		)
	}
	_ = tw.Flush()
	return 0
}

func runUpload(ctx context.Context, api *client.Client, workDir string, args []string, stdout, stderr io.Writer) int {
	fsFlags := flag.NewFlagSet("upload", flag.ContinueOnError)
	fsFlags.SetOutput(stderr)
	asPath := fsFlags.String("as", "", "remote path inside the project vault (for single-file uploads)")
	categoryFlag := fsFlags.String("category", "", "file category: scratch or external (auto-detected if omitted)")
	if err := fsFlags.Parse(args); err != nil {
		return 1
	}
	if fsFlags.NArg() < 2 {
		fmt.Fprintln(stderr, "usage: hvault upload [--as <remote-path>] [--category scratch|external] <project> <local-file-or-dir>...")
		return 1
	}
	project := fsFlags.Arg(0)
	if err := handoff.ValidateProjectName(project); err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return 1
	}
	if api.Token == "" {
		fmt.Fprintln(stderr, "error: HVAULT_TOKEN is not set (set HVAULT_TOKEN or configure ~/.hvault/config)")
		return 1
	}

	localPaths := fsFlags.Args()[1:]
	if *asPath != "" && len(localPaths) > 1 {
		fmt.Fprintln(stderr, "error: --as can only be used when uploading a single file")
		return 1
	}

	absWorkDir, _ := filepath.Abs(workDir)
	scratchRoot := filepath.Join(absWorkDir, ".hvault", project, "scratch")

	type uploadItem struct {
		localPath  string
		remotePath string
		category   string
	}
	var items []uploadItem

	for _, lp := range localPaths {
		absLP, err := filepath.Abs(lp)
		if err != nil {
			fmt.Fprintf(stderr, "error resolving %s: %v\n", lp, err)
			return 1
		}
		info, err := os.Stat(absLP)
		if err != nil {
			fmt.Fprintf(stderr, "error accessing %s: %v\n", lp, err)
			return 1
		}

		isExternal := isOutsideDir(absWorkDir, absLP)
		cat := strings.ToLower(strings.TrimSpace(*categoryFlag))
		if cat == "" {
			if isExternal {
				cat = store.FileCategoryExternal
			} else {
				cat = store.FileCategoryScratch
			}
		}

		if info.IsDir() {
			if *asPath != "" {
				fmt.Fprintln(stderr, "error: --as cannot be used with a directory")
				return 1
			}
			basePrefix := cat + "/" + filepath.Base(absLP)
			if !isOutsideDir(scratchRoot, absLP) {
				if rel, err := filepath.Rel(scratchRoot, absLP); err == nil && rel == "." {
					basePrefix = "scratch"
				}
			}
			walkErr := filepath.WalkDir(absLP, func(p string, d fs.DirEntry, err error) error {
				if err != nil || d.IsDir() {
					return err
				}
				rel, err := filepath.Rel(absLP, p)
				if err != nil {
					return err
				}
				rem := filepath.ToSlash(filepath.Join(basePrefix, rel))
				items = append(items, uploadItem{localPath: p, remotePath: rem, category: cat})
				return nil
			})
			if walkErr != nil {
				fmt.Fprintf(stderr, "error walking %s: %v\n", lp, walkErr)
				return 1
			}
			continue
		}

		rem := strings.TrimSpace(*asPath)
		if rem == "" {
			if !isOutsideDir(scratchRoot, absLP) {
				if rel, err := filepath.Rel(scratchRoot, absLP); err == nil {
					rem = "scratch/" + filepath.ToSlash(rel)
				}
			}
			if rem == "" {
				rem = cat + "/" + filepath.Base(absLP)
			}
		}
		items = append(items, uploadItem{localPath: absLP, remotePath: rem, category: cat})
	}

	if len(items) == 0 {
		fmt.Fprintln(stdout, "No files to upload.")
		return 0
	}

	for _, item := range items {
		normRemote, err := handoff.ValidateFilePath(item.remotePath)
		if err != nil {
			fmt.Fprintf(stderr, "error: %v (%s)\n", err, item.remotePath)
			return 1
		}
		data, err := os.ReadFile(item.localPath)
		if err != nil {
			fmt.Fprintf(stderr, "error reading %s: %v\n", item.localPath, err)
			return 1
		}
		ct := http.DetectContentType(data)
		saved, err := api.UploadFile(ctx, project, normRemote, item.category, ct, data)
		if err != nil {
			fmt.Fprintf(stderr, "error uploading %s: %v\n", normRemote, err)
			return 1
		}
		fmt.Fprintf(stdout, "Uploaded %s -> %s/%s (%s, %s)\n",
			item.localPath, project, saved.Path, saved.Category, store.FormatBytes(saved.SizeBytes))
	}
	return 0
}

func isOutsideDir(baseDir, targetPath string) bool {
	if baseDir == "" {
		return true
	}
	rel, err := filepath.Rel(baseDir, targetPath)
	if err != nil {
		return true
	}
	return rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator))
}

func runFiles(ctx context.Context, api *client.Client, args []string, stdout, stderr io.Writer) int {
	fsFlags := flag.NewFlagSet("files", flag.ContinueOnError)
	fsFlags.SetOutput(stderr)
	if err := fsFlags.Parse(args); err != nil {
		return 1
	}
	if fsFlags.NArg() != 1 {
		fmt.Fprintln(stderr, "usage: hvault files <project>")
		return 1
	}
	project := fsFlags.Arg(0)
	if err := handoff.ValidateProjectName(project); err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return 1
	}
	if api.Token == "" {
		fmt.Fprintln(stderr, "error: HVAULT_TOKEN is not set (set HVAULT_TOKEN or configure ~/.hvault/config)")
		return 1
	}

	res, err := api.ListFiles(ctx, project)
	if err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return 1
	}
	if len(res.Files) == 0 {
		fmt.Fprintf(stdout, "No attached files in %q. Upload one with: hvault upload %s <path>\n", project, project)
		return 0
	}

	tw := tabwriter.NewWriter(stdout, 0, 4, 2, ' ', 0)
	fmt.Fprintln(tw, "PATH\tCATEGORY\tSIZE\tUPDATED")
	for _, f := range res.Files {
		fmt.Fprintf(tw, "%s\t%s\t%s\t%s\n",
			f.Path, f.Category, store.FormatBytes(f.SizeBytes), f.UpdatedAt.UTC().Format(time.RFC3339))
	}
	_ = tw.Flush()
	fmt.Fprintf(stdout, "\nTotal: %d file(s), %s\n", len(res.Files), store.FormatBytes(res.TotalBytes))
	return 0
}

func runDownload(ctx context.Context, api *client.Client, workDir string, args []string, stdout, stderr io.Writer) int {
	fsFlags := flag.NewFlagSet("download", flag.ContinueOnError)
	fsFlags.SetOutput(stderr)
	outPath := fsFlags.String("out", "", "local destination file or directory")
	if err := fsFlags.Parse(args); err != nil {
		return 1
	}
	if fsFlags.NArg() < 1 || fsFlags.NArg() > 2 {
		fmt.Fprintln(stderr, "usage: hvault download [--out <local-path>] <project> [remote-path]")
		return 1
	}
	project := fsFlags.Arg(0)
	if err := handoff.ValidateProjectName(project); err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return 1
	}
	if api.Token == "" {
		fmt.Fprintln(stderr, "error: HVAULT_TOKEN is not set (set HVAULT_TOKEN or configure ~/.hvault/config)")
		return 1
	}

	if fsFlags.NArg() == 2 {
		remotePath, err := handoff.ValidateFilePath(fsFlags.Arg(1))
		if err != nil {
			fmt.Fprintf(stderr, "error: %v\n", err)
			return 1
		}
		meta, data, err := api.DownloadFile(ctx, project, remotePath)
		if err != nil {
			fmt.Fprintf(stderr, "error: %v\n", err)
			return 1
		}
		dest := strings.TrimSpace(*outPath)
		if dest == "" {
			dest = client.LocalFilePath(workDir, project, remotePath)
		}
		if err := os.MkdirAll(filepath.Dir(dest), 0o755); err != nil {
			fmt.Fprintf(stderr, "error creating directory: %v\n", err)
			return 1
		}
		if err := os.WriteFile(dest, data, 0o644); err != nil {
			fmt.Fprintf(stderr, "error writing %s: %v\n", dest, err)
			return 1
		}
		fmt.Fprintf(stdout, "Downloaded %s/%s -> %s (%s)\n", project, remotePath, dest, store.FormatBytes(meta.SizeBytes))
		return 0
	}

	// Download all files in the project.
	list, err := api.ListFiles(ctx, project)
	if err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return 1
	}
	if len(list.Files) == 0 {
		fmt.Fprintf(stdout, "No attached files in %q.\n", project)
		return 0
	}
	for _, f := range list.Files {
		_, data, err := api.DownloadFile(ctx, project, f.Path)
		if err != nil {
			fmt.Fprintf(stderr, "error downloading %s: %v\n", f.Path, err)
			return 1
		}
		dest := client.LocalFilePath(workDir, project, f.Path)
		if strings.TrimSpace(*outPath) != "" {
			dest = filepath.Join(strings.TrimSpace(*outPath), filepath.FromSlash(f.Path))
		}
		if err := os.MkdirAll(filepath.Dir(dest), 0o755); err != nil {
			fmt.Fprintf(stderr, "error creating directory: %v\n", err)
			return 1
		}
		if err := os.WriteFile(dest, data, 0o644); err != nil {
			fmt.Fprintf(stderr, "error writing %s: %v\n", dest, err)
			return 1
		}
		fmt.Fprintf(stdout, "Downloaded %s/%s -> %s (%s)\n", project, f.Path, dest, store.FormatBytes(f.SizeBytes))
	}
	return 0
}

func runDeleteFile(ctx context.Context, api *client.Client, args []string, stdout, stderr io.Writer) int {
	fsFlags := flag.NewFlagSet("rm", flag.ContinueOnError)
	fsFlags.SetOutput(stderr)
	if err := fsFlags.Parse(args); err != nil {
		return 1
	}
	if fsFlags.NArg() != 2 {
		fmt.Fprintln(stderr, "usage: hvault rm <project> <remote-path>")
		return 1
	}
	project := fsFlags.Arg(0)
	if err := handoff.ValidateProjectName(project); err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return 1
	}
	remotePath, err := handoff.ValidateFilePath(fsFlags.Arg(1))
	if err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return 1
	}
	if api.Token == "" {
		fmt.Fprintln(stderr, "error: HVAULT_TOKEN is not set (set HVAULT_TOKEN or configure ~/.hvault/config)")
		return 1
	}
	if err := api.DeleteFile(ctx, project, remotePath); err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return 1
	}
	fmt.Fprintf(stdout, "Deleted %s/%s\n", project, remotePath)
	return 0
}

func maybeRunAutoUpgrade(ctx context.Context, apiURL string, stderr io.Writer) {
	if !upgrade.IsAutoUpgradeEnabled(os.Getenv) {
		return
	}
	exePath, err := os.Executable()
	if err != nil {
		return
	}
	if resolved, err := filepath.EvalSymlinks(exePath); err == nil {
		exePath = resolved
	}
	if upgrade.IsTemporaryGoRun(exePath) {
		return
	}
	statePath, err := upgrade.DefaultStatePath()
	if err != nil {
		return
	}
	res, err := upgrade.MaybeAutoUpgrade(ctx, nil, apiURL, exePath, statePath, time.Now().UTC())
	if err != nil || !res.Upgraded {
		return
	}
	shortSHA := res.SHA256
	if len(shortSHA) > 12 {
		shortSHA = shortSHA[:12]
	}
	fmt.Fprintf(stderr, "hvault: auto-upgraded to %s (%s) — new version will run on next invocation\n", res.Version, shortSHA)
}

func runUpgrade(ctx context.Context, cfg config.Config, args []string, stdout, stderr io.Writer) int {
	fsFlags := flag.NewFlagSet("upgrade", flag.ContinueOnError)
	fsFlags.SetOutput(stderr)
	apiURLFlag := fsFlags.String("api-url", cfg.APIURL, "hvault API base URL")
	checkOnly := fsFlags.Bool("check", false, "check whether a newer version is available without installing")
	force := fsFlags.Bool("force", false, "re-download and replace the CLI binary even if already up to date")
	noSkill := fsFlags.Bool("no-skill", false, "skip refreshing installed AI agent skills after upgrading")
	if err := fsFlags.Parse(args); err != nil {
		return 1
	}

	exePath, err := os.Executable()
	if err != nil {
		fmt.Fprintf(stderr, "error locating current executable: %v\n", err)
		return 1
	}
	if resolved, err := filepath.EvalSymlinks(exePath); err == nil {
		exePath = resolved
	}

	apiURL := strings.TrimRight(strings.TrimSpace(*apiURLFlag), "/")
	if apiURL == "" {
		apiURL = cfg.APIURL
	}

	res, err := upgrade.Check(ctx, nil, apiURL, exePath, runtime.GOOS, runtime.GOARCH)
	if err != nil {
		fmt.Fprintf(stderr, "error checking for updates: %v\n", err)
		return 1
	}

	shortRemote := res.Remote.SHA256
	if len(shortRemote) > 12 {
		shortRemote = shortRemote[:12]
	}

	if *checkOnly {
		if res.UpdateAvailable {
			fmt.Fprintf(stdout, "Update available: %s -> %s (%s)\nRun 'hvault upgrade' to install.\n",
				res.LocalVersion, res.Remote.Version, shortRemote)
		} else {
			fmt.Fprintf(stdout, "hvault is already up to date (%s, %s).\n", res.LocalVersion, shortRemote)
		}
		return 0
	}

	if !res.UpdateAvailable && !*force {
		fmt.Fprintf(stdout, "hvault is already up to date (%s, %s).\n", res.LocalVersion, shortRemote)
		return 0
	}

	fmt.Fprintf(stdout, "Upgrading hvault (%s/%s) from %s...\n", runtime.GOOS, runtime.GOARCH, res.Remote.DownloadURL)
	if err := upgrade.Apply(ctx, nil, res.Remote.DownloadURL, exePath, res.Remote.SHA256); err != nil {
		fmt.Fprintf(stderr, "error upgrading hvault: %v\n", err)
		return 1
	}
	fmt.Fprintf(stdout, "Upgraded hvault -> %s (%s, %s)\n", exePath, res.Remote.Version, shortRemote)
	if !*noSkill {
		autoInstallDetectedSkills(stdout, stderr)
	}
	return 0
}

func printUsage(w io.Writer) {
	fmt.Fprint(w, `hvault - git stash for AI agents

Usage:
  hvault login         [--api-url <url>]                   Sign in/register with Google, save credentials, and install AI skills
  hvault whoami                                            Show current account, storage quota, retention, and membership status
  hvault upgrade       [--check | --force]                 Upgrade the hvault CLI binary in place (auto-checks every 24h)
  hvault version                                           Show installed hvault CLI version
  hvault install-skill [--tool <ids>]                      Detect AI coding tools (Antigravity, Claude, Cursor, Codex, ...) and install SKILL.md
  hvault mcp                                               Run stdio MCP server exposing hvault tools to AI agents
  hvault create [--agent <name>] <project>                 Create a project and scaffold .hvault/<project>/handoff.md
  hvault push   [--agent <name>] <project>                 Upload local handoff.md as a new immutable version
  hvault pop    [--prev | --version <n>] <project>         Fetch latest, previous, or specific handoff.md and print to stdout
  hvault list                                              List all projects in the workspace
  hvault upload [--as <path>] [--category scratch|external] <project> <local-path>...  Upload scratch or external files
  hvault files  <project>                                  List attached scratch and external files in a project
  hvault download [--out <path>] <project> [remote-path]   Download one or all attached files from a project
  hvault rm     <project> <remote-path>                    Delete an attached file from a project

Configuration:
  HVAULT_TOKEN         Bearer API token (required)
  HVAULT_API_URL       API base URL (default: http://localhost:8080)
  HVAULT_AGENT         Default agent name (optional)
  HVAULT_AUTO_UPGRADE  Set to 0 or false to disable automatic daily CLI upgrades
  ~/.hvault/config     Optional config file (key=value or JSON)
`)
}
