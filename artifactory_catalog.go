// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

package collector

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"path"
	"sort"
	"strings"
	"time"
)

type artifactoryRepoResponse struct {
	Key         string `json:"key"`
	RClass      string `json:"rclass"`
	PackageType string `json:"packageType"`
	URL         string `json:"url"`
}

type artifactoryAQLResponse struct {
	Results []artifactoryAQLItem `json:"results"`
	Range   *artifactoryAQLRange `json:"range,omitempty"`
}

type artifactoryAQLRange struct {
	StartPos int `json:"start_pos"`
	EndPos   int `json:"end_pos"`
	Total    int `json:"total"`
}

type artifactoryAQLItem struct {
	Repo       string `json:"repo"`
	Path       string `json:"path"`
	Name       string `json:"name"`
	Size       int64  `json:"size"`
	ActualSHA1 string `json:"actual_sha1"`
	SHA256     string `json:"sha256"`
	Created    string `json:"created"`
	Modified   string `json:"modified"`
}

type artifactoryStorageListResponse struct {
	Repo  string                   `json:"repo"`
	Files []artifactoryStorageFile `json:"files"`
}

type artifactoryStorageFile struct {
	URI          string `json:"uri"`
	Size         int64  `json:"size"`
	SHA1         string `json:"sha1"`
	SHA2         string `json:"sha2"`
	LastModified string `json:"lastModified"`
}

func (p HTTPMetadataProvider) fetchArtifactoryCatalog(ctx context.Context, target FetchTarget) (MetadataDocument, error) {
	repo := strings.TrimSpace(target.Repository)
	if repo == "" {
		return MetadataDocument{}, fmt.Errorf("artifactory catalog discovery requires repository")
	}
	apiBase := artifactoryAPIBase(target)
	if apiBase == "" {
		return MetadataDocument{}, fmt.Errorf("artifactory catalog discovery requires api_url or registry URL")
	}
	startedAt := time.Now().UTC()

	hosting := catalogHostingEntry{
		Provider:   firstNonBlank(target.Base.Provider, "jfrog"),
		Repository: repo,
		Ecosystem:  string(target.Base.Ecosystem),
	}
	var extraWarnings []catalogWarningEntry
	repoURL := apiBase + "/api/repositories/" + url.PathEscape(repo)
	repoBody, _, _, err := p.doRequest(ctx, target, http.MethodGet, repoURL, jsonMetadataAcceptHeader, "", nil)
	if err != nil {
		if shouldAbortSecondaryFetch(ctx, err) {
			return MetadataDocument{}, err
		}
		extraWarnings = append(extraWarnings, secondaryFetchWarning("artifactory-repo:"+repo, "artifactory repository metadata", err))
	} else {
		var repoInfo artifactoryRepoResponse
		if err := json.Unmarshal(repoBody, &repoInfo); err != nil {
			extraWarnings = append(extraWarnings, secondaryMalformedWarning("artifactory-repo:"+repo, "artifactory repository metadata"))
		} else {
			hosting.RepositoryType = strings.TrimSpace(repoInfo.RClass)
			hosting.UpstreamURL = sanitizeURL(repoInfo.URL)
			if eco := normalizeArtifactoryPackageType(repoInfo.PackageType); eco != "" {
				hosting.Ecosystem = string(eco)
			}
		}
	}

	pkgLimit := targetPackageLimit(target)
	verLimit := targetVersionLimit(target)
	maxItems := min(1000, max(100, pkgLimit*verLimit*2))

	var items []artifactoryAQLItem
	var sourceURI string
	if target.DiscoveryMode == DiscoveryModeArtifactoryStorage {
		storageURL := apiBase + "/api/storage/" + url.PathEscape(repo) + "?list=1&deep=1&listFolders=0"
		sourceURI = storageURL
		body, _, _, err := p.doRequest(ctx, target, http.MethodGet, storageURL, jsonMetadataAcceptHeader, "", nil)
		if err != nil {
			return MetadataDocument{}, err
		}
		var listResp artifactoryStorageListResponse
		if err := json.Unmarshal(body, &listResp); err != nil {
			return MetadataDocument{}, fmt.Errorf("parse artifactory storage list: %w", err)
		}
		items = artifactoryStorageItems(repo, listResp.Files)
	} else {
		aqlURL := apiBase + "/api/search/aql"
		sourceURI = aqlURL
		query := fmt.Sprintf(`items.find({"repo":"%s"}).sort({"$desc":["modified"]}).limit(%d)`, escapeAQLString(repo), maxItems+1)
		body, _, _, err := p.doRequest(ctx, target, http.MethodPost, aqlURL, jsonMetadataAcceptHeader, "text/plain", []byte(query))
		if err != nil {
			return MetadataDocument{}, err
		}
		var aqlResp artifactoryAQLResponse
		if err := json.Unmarshal(body, &aqlResp); err != nil {
			return MetadataDocument{}, fmt.Errorf("parse artifactory AQL response: %w", err)
		}
		items = aqlResp.Results
		aqlTruncated := false
		if len(items) > maxItems {
			items = items[:maxItems]
			aqlTruncated = true
		}
		if aqlResp.Range != nil && aqlResp.Range.Total > len(items) {
			aqlTruncated = true
		}
		if aqlTruncated {
			extraWarnings = append(extraWarnings, catalogWarningEntry{
				WarningKey:  "aql-limit:" + hosting.Repository,
				WarningCode: "package_limit_truncated",
				Severity:    "warning",
				Message:     fmt.Sprintf("artifactory AQL query truncated results at %d items; additional packages or versions may exist", len(items)),
			})
		}
	}

	bundle := buildArtifactoryCatalogBundle(target, apiBase, hosting, items, pkgLimit)
	bundle.Warnings = append(bundle.Warnings, extraWarnings...)
	encoded, err := json.Marshal(bundle)
	if err != nil {
		return MetadataDocument{}, fmt.Errorf("encode artifactory catalog bundle: %w", err)
	}
	return MetadataDocument{
		Body:         encoded,
		SourceURI:    safeSourceURI(sourceURI),
		DocumentType: documentTypeCatalog,
		ObservedAt:   startedAt,
	}, nil
}

func isAuthOrRateFailure(err error) bool {
	var rf RegistryFailure
	if !errors.As(err, &rf) {
		return false
	}
	return rf.Class == RegistryFailureAuthDenied || rf.Class == RegistryFailureRateLimited
}

func artifactoryAPIBase(target FetchTarget) string {
	if strings.TrimSpace(target.APIURL) != "" {
		return strings.TrimRight(strings.TrimSpace(target.APIURL), "/")
	}
	reg := strings.TrimRight(firstNonBlank(target.RegistryURL, target.Base.Registry), "/")
	if idx := strings.Index(reg, "/artifactory"); idx >= 0 {
		return reg[:idx+len("/artifactory")]
	}
	if reg != "" && !strings.HasPrefix(reg, "http://") && !strings.HasPrefix(reg, "https://") {
		return "https://" + reg
	}
	return reg
}

func escapeAQLString(s string) string {
	s = strings.ReplaceAll(s, `\`, `\\`)
	return strings.ReplaceAll(s, `"`, `\"`)
}

func artifactoryStorageItems(repo string, files []artifactoryStorageFile) []artifactoryAQLItem {
	items := make([]artifactoryAQLItem, 0, len(files))
	for _, f := range files {
		cleanURI := strings.TrimLeft(strings.TrimSpace(f.URI), "/")
		if cleanURI == "" {
			continue
		}
		dir := path.Dir(cleanURI)
		if dir == "." {
			dir = ""
		}
		items = append(items, artifactoryAQLItem{
			Repo:       repo,
			Path:       dir,
			Name:       path.Base(cleanURI),
			Size:       f.Size,
			ActualSHA1: f.SHA1,
			SHA256:     f.SHA2,
			Modified:   f.LastModified,
		})
	}
	return items
}

func buildArtifactoryCatalogBundle(
	target FetchTarget,
	apiBase string,
	hosting catalogHostingEntry,
	items []artifactoryAQLItem,
	pkgLimit int,
) catalogBundle {
	type pkgAcc struct {
		entry    catalogPackageEntry
		versions map[string]*catalogVersionEntry
		latest   time.Time
	}
	grouped := map[string]*pkgAcc{}
	for _, item := range items {
		pkgName, namespace, version := parseArtifactoryArtifactCoords(target.Base.Ecosystem, item.Path, item.Name)
		if pkgName == "" {
			continue
		}
		key := namespace + "\x00" + pkgName
		acc, ok := grouped[key]
		if !ok {
			acc = &pkgAcc{
				entry: catalogPackageEntry{
					Name:       pkgName,
					Namespace:  namespace,
					Ecosystem:  string(target.Base.Ecosystem),
					Visibility: string(target.Base.Visibility),
				},
				versions: map[string]*catalogVersionEntry{},
			}
			grouped[key] = acc
		}
		modTime := parseTimestamp(firstNonBlank(item.Modified, item.Created))
		if modTime.After(acc.latest) {
			acc.latest = modTime
		}
		if version == "" {
			continue
		}
		ve, ok := acc.versions[version]
		if !ok {
			ve = &catalogVersionEntry{
				Version:     version,
				PublishedAt: firstNonBlank(item.Modified, item.Created),
			}
			acc.versions[version] = ve
		}
		relPath := strings.Trim(path.Join(item.Path, item.Name), "/")
		artURL := sanitizeURL(apiBase + "/" + url.PathEscape(hosting.Repository) + "/" + relPath)
		ve.Artifacts = append(ve.Artifacts, genericArtifact{
			Key:    relPath,
			Path:   relPath,
			URL:    artURL,
			Size:   item.Size,
			SHA1:   strings.TrimSpace(item.ActualSHA1),
			SHA256: strings.TrimSpace(item.SHA256),
		})
	}

	keys := make([]string, 0, len(grouped))
	for k := range grouped {
		keys = append(keys, k)
	}
	sort.Slice(keys, func(i, j int) bool {
		ti, tj := grouped[keys[i]].latest, grouped[keys[j]].latest
		if !ti.Equal(tj) {
			return ti.After(tj)
		}
		return keys[i] < keys[j]
	})

	bundle := catalogBundle{
		Hosting: []catalogHostingEntry{hosting},
	}
	for i, k := range keys {
		if i >= pkgLimit {
			bundle.Warnings = append(bundle.Warnings, catalogWarningEntry{
				WarningKey:  "package-limit:" + hosting.Repository,
				WarningCode: "package_limit_truncated",
				Severity:    "warning",
				Message:     fmt.Sprintf("artifactory catalog discovered %d packages; kept %d due to package_limit %d", len(keys), pkgLimit, pkgLimit),
			})
			break
		}
		acc := grouped[k]
		for _, ve := range acc.versions {
			acc.entry.Versions = append(acc.entry.Versions, *ve)
		}
		bundle.Packages = append(bundle.Packages, acc.entry)
	}
	return bundle
}

func isArtifactorySidecarFile(lowerName string) bool {
	for _, suffix := range []string{".sha1", ".sha256", ".sha512", ".md5", ".asc"} {
		if strings.HasSuffix(lowerName, suffix) {
			return true
		}
	}
	return false
}

func parseArtifactoryArtifactCoords(ecosystem Ecosystem, itemPath, fileName string) (name, namespace, version string) {
	trimmedName := strings.TrimSpace(fileName)
	lowerName := strings.ToLower(trimmedName)
	if trimmedName == "" || isArtifactorySidecarFile(lowerName) {
		return "", "", ""
	}
	base := strings.TrimSuffix(trimmedName, ".tgz")
	base = strings.TrimSuffix(base, ".tar.gz")
	base = strings.TrimSuffix(base, ".whl")
	base = strings.TrimSuffix(base, ".zip")
	base = strings.TrimSuffix(base, ".jar")
	base = strings.TrimSuffix(base, ".pom")
	base = strings.TrimSuffix(base, ".nupkg")
	base = strings.TrimSuffix(base, ".crate")
	base = strings.TrimSuffix(base, ".gem")
	if base == "" {
		return "", "", ""
	}
	cleanPath := strings.Trim(strings.TrimSpace(itemPath), "/")
	parts := strings.Split(cleanPath, "/")

	switch ecosystem {
	case EcosystemMaven:
		if strings.HasPrefix(lowerName, "maven-metadata") && strings.HasSuffix(lowerName, ".xml") {
			return "", "", ""
		}
		// Standard Maven layout: group/segments/artifact/version/artifact-version.jar
		if len(parts) < 3 {
			return "", "", ""
		}
		ver := parts[len(parts)-1]
		art := parts[len(parts)-2]
		ns := strings.Join(parts[:len(parts)-2], ".")
		if art == "" || ver == "" || ns == "" {
			return "", "", ""
		}
		prefix := art + "-" + ver
		if !strings.HasPrefix(trimmedName, prefix) || len(trimmedName) <= len(prefix) {
			return "", "", ""
		}
		next := trimmedName[len(prefix)]
		if next != '.' && next != '-' {
			return "", "", ""
		}
		return art, ns, ver
	case EcosystemNPM:
		// Standard Artifactory npm layout: @scope/pkg/-/pkg-1.0.0.tgz OR pkg/-/pkg-1.0.0.tgz
		if len(parts) >= 2 && parts[len(parts)-1] == "-" {
			pkg := parts[len(parts)-2]
			if len(parts) >= 3 && strings.HasPrefix(parts[len(parts)-3], "@") {
				pkg = parts[len(parts)-3] + "/" + pkg
			}
			ver := extractTrailingVersion(base)
			return pkg, "", ver
		}
	}
	if len(parts) > 0 && parts[0] != "" && parts[0] != "." {
		pkg := parts[0]
		if idx := strings.LastIndexByte(base, '-'); idx > 0 && base[:idx] == pkg {
			return pkg, "", base[idx+1:]
		}
		return pkg, "", extractTrailingVersion(base)
	}
	if idx := strings.LastIndexByte(base, '-'); idx > 0 {
		return base[:idx], "", base[idx+1:]
	}
	return base, "", ""
}

func extractTrailingVersion(base string) string {
	for i := 0; i < len(base); i++ {
		if base[i] == '-' && i+1 < len(base) && base[i+1] >= '0' && base[i+1] <= '9' {
			return base[i+1:]
		}
	}
	return ""
}
