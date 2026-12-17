package toolman

type Asset struct {
	URL     string `json:"url"`
	SHA256  string `json:"sha256"`
	Archive string `json:"archive"`
	Member  string `json:"member,omitempty"`
}

type Release struct {
	Tool           string           `json:"tool"`
	Version        string           `json:"version"`
	License        string           `json:"license"`
	ChecksumSource string           `json:"checksum_source"`
	Assets         map[string]Asset `json:"assets"`
}

const gh = "https://github.com/"

var releases = []Release{
	{
		Tool: "gitleaks", Version: "8.30.1", License: "MIT",
		ChecksumSource: "gitleaks_8.30.1_checksums.txt published with the upstream release",
		Assets: map[string]Asset{
			"linux/amd64":   {gh + "gitleaks/gitleaks/releases/download/v8.30.1/gitleaks_8.30.1_linux_x64.tar.gz", "551f6fc83ea457d62a0d98237cbad105af8d557003051f41f3e7ca7b3f2470eb", "tar.gz", "gitleaks"},
			"linux/arm64":   {gh + "gitleaks/gitleaks/releases/download/v8.30.1/gitleaks_8.30.1_linux_arm64.tar.gz", "e4a487ee7ccd7d3a7f7ec08657610aa3606637dab924210b3aee62570fb4b080", "tar.gz", "gitleaks"},
			"darwin/amd64":  {gh + "gitleaks/gitleaks/releases/download/v8.30.1/gitleaks_8.30.1_darwin_x64.tar.gz", "dfe101a4db2255fc85120ac7f3d25e4342c3c20cf749f2c20a18081af1952709", "tar.gz", "gitleaks"},
			"darwin/arm64":  {gh + "gitleaks/gitleaks/releases/download/v8.30.1/gitleaks_8.30.1_darwin_arm64.tar.gz", "b40ab0ae55c505963e365f271a8d3846efbc170aa17f2607f13df610a9aeb6a5", "tar.gz", "gitleaks"},
			"windows/amd64": {gh + "gitleaks/gitleaks/releases/download/v8.30.1/gitleaks_8.30.1_windows_x64.zip", "d29144deff3a68aa93ced33dddf84b7fdc26070add4aa0f4513094c8332afc4e", "zip", "gitleaks.exe"},
			"windows/arm64": {gh + "gitleaks/gitleaks/releases/download/v8.30.1/gitleaks_8.30.1_windows_arm64.zip", "b95f5e4f5c425cedca7ee203d9afd29597e692c4924a12ed42f970537c72cc0f", "zip", "gitleaks.exe"},
		},
	},
	{
		Tool: "osv-scanner", Version: "2.7.1", License: "Apache-2.0",
		ChecksumSource: "osv-scanner_SHA256SUMS published with the upstream release",
		Assets: map[string]Asset{
			"linux/amd64":   {gh + "google/osv-scanner/releases/download/v2.7.1/osv-scanner_linux_amd64", "fb7dab19a8bd9bbe5c3189f09d4b7ee1820c9553a23bac202648a56efd2f6ee8", "raw", ""},
			"linux/arm64":   {gh + "google/osv-scanner/releases/download/v2.7.1/osv-scanner_linux_arm64", "983d22fbad9724514e3fcc6acc83b5fa64c5ffa6b0d9f510028f22c1b223ff81", "raw", ""},
			"darwin/amd64":  {gh + "google/osv-scanner/releases/download/v2.7.1/osv-scanner_darwin_amd64", "b8420d5485ba792626315f1bf9a5a2046e971d38eea75bf9090c38852dbc3b1b", "raw", ""},
			"darwin/arm64":  {gh + "google/osv-scanner/releases/download/v2.7.1/osv-scanner_darwin_arm64", "b22c02877a811c8f78956e8643efa554932b7378f590d13f8e97d4e9448a29f3", "raw", ""},
			"windows/amd64": {gh + "google/osv-scanner/releases/download/v2.7.1/osv-scanner_windows_amd64.exe", "7121dcf420aefbbf89a7f0050c4d3094e079ff93afd334dfc96f16b02ec85800", "raw", ""},
			"windows/arm64": {gh + "google/osv-scanner/releases/download/v2.7.1/osv-scanner_windows_arm64.exe", "5f3998b55c9268f8468502bbcb60645038fd5b145ee5e685e6ae2a32e923afc7", "raw", ""},
		},
	},
	{
		Tool: "actionlint", Version: "1.7.12", License: "MIT",
		ChecksumSource: "actionlint_1.7.12_checksums.txt published with the upstream release",
		Assets: map[string]Asset{
			"linux/amd64":   {gh + "rhysd/actionlint/releases/download/v1.7.12/actionlint_1.7.12_linux_amd64.tar.gz", "8aca8db96f1b94770f1b0d72b6dddcb1ebb8123cb3712530b08cc387b349a3d8", "tar.gz", "actionlint"},
			"linux/arm64":   {gh + "rhysd/actionlint/releases/download/v1.7.12/actionlint_1.7.12_linux_arm64.tar.gz", "325e971b6ba9bfa504672e29be93c24981eeb1c07576d730e9f7c8805afff0c6", "tar.gz", "actionlint"},
			"darwin/amd64":  {gh + "rhysd/actionlint/releases/download/v1.7.12/actionlint_1.7.12_darwin_amd64.tar.gz", "5b44c3bc2255115c9b69e30efc0fecdf498fdb63c5d58e17084fd5f16324c644", "tar.gz", "actionlint"},
			"darwin/arm64":  {gh + "rhysd/actionlint/releases/download/v1.7.12/actionlint_1.7.12_darwin_arm64.tar.gz", "aba9ced2dee8d27fecca3dc7feb1a7f9a52caefa1eb46f3271ea66b6e0e6953f", "tar.gz", "actionlint"},
			"windows/amd64": {gh + "rhysd/actionlint/releases/download/v1.7.12/actionlint_1.7.12_windows_amd64.zip", "6e7241b51e6817ea6a047693d8e6fed13b31819c9a0dd6c5a726e1592d22f6e9", "zip", "actionlint.exe"},
			"windows/arm64": {gh + "rhysd/actionlint/releases/download/v1.7.12/actionlint_1.7.12_windows_arm64.zip", "cadcf7ea4efe3a68728893813643cebe1185e5b1d4be5b96245f65c9a4d5ea41", "zip", "actionlint.exe"},
		},
	},
	{
		Tool: "trivy", Version: "0.77.0", License: "Apache-2.0",
		ChecksumSource: "trivy_0.77.0_checksums.txt published with the upstream release (also signed with Sigstore upstream)",
		Assets: map[string]Asset{
			"linux/amd64":   {gh + "aquasecurity/trivy/releases/download/v0.77.0/trivy_0.77.0_Linux-64bit.tar.gz", "c9504e6ff8184b91e8e7266c84ad8538f76347f1e5488e07cb083855883cd9a6", "tar.gz", "trivy"},
			"linux/arm64":   {gh + "aquasecurity/trivy/releases/download/v0.77.0/trivy_0.77.0_Linux-ARM64.tar.gz", "fd74c0251b136a68532f1cdbe38c3a52c2da1b4f11b0b81f643babfbc36ca595", "tar.gz", "trivy"},
			"darwin/amd64":  {gh + "aquasecurity/trivy/releases/download/v0.77.0/trivy_0.77.0_macOS-64bit.tar.gz", "80418b41b3371b2013a28d438f6051e0d430ba6619a71efb4bcb423b367fdfd7", "tar.gz", "trivy"},
			"darwin/arm64":  {gh + "aquasecurity/trivy/releases/download/v0.77.0/trivy_0.77.0_macOS-ARM64.tar.gz", "83a0ed9b360e31c07b9bdfed3dadea01136f83fbe3b7f6f57112b2aa033783c5", "tar.gz", "trivy"},
			"windows/amd64": {gh + "aquasecurity/trivy/releases/download/v0.77.0/trivy_0.77.0_windows-64bit.zip", "a9edb7f1fa8cc1617368dc9012a949448f37e0649f3995028bf15d0915115ceb", "zip", "trivy.exe"},
		},
	},
	{
		Tool: "hadolint", Version: "2.16.1", License: "GPL-3.0",
		ChecksumSource: "checksums.sha256 published with the upstream release",
		Assets: map[string]Asset{
			"linux/amd64":   {gh + "hadolint/hadolint/releases/download/v2.16.1/hadolint-linux-x86_64", "a61d39d96e6567f80066a978f37374116392ebae7024f1e09130eb1c96402244", "raw", ""},
			"linux/arm64":   {gh + "hadolint/hadolint/releases/download/v2.16.1/hadolint-linux-arm64", "1456de767eff1cdd566a4a2f73d600f98d9f7af7e010212de98b40a02e02802e", "raw", ""},
			"darwin/amd64":  {gh + "hadolint/hadolint/releases/download/v2.16.1/hadolint-macos-x86_64", "a92fe0bfefe1d4aa5082c54ad051f1e9c8b5b21f0a9cfa475867ee1cd5882672", "raw", ""},
			"darwin/arm64":  {gh + "hadolint/hadolint/releases/download/v2.16.1/hadolint-macos-arm64", "9c04539bd0eb6306b07bb42431013ddc2099f3d3e2363449df11709008d61712", "raw", ""},
			"windows/amd64": {gh + "hadolint/hadolint/releases/download/v2.16.1/hadolint-windows-x86_64.exe", "5a6143afe4def7cab2d0f7deb1038171ee16095c2a020df648fdb75d541301da", "raw", ""},
		},
	},
	{
		Tool: "shellcheck", Version: "0.11.0", License: "GPL-3.0",
		ChecksumSource: "computed by Release Guard maintainers from the upstream release assets on 2026-12-14; upstream publishes no checksum file",
		Assets: map[string]Asset{
			"linux/amd64":  {gh + "koalaman/shellcheck/releases/download/v0.11.0/shellcheck-v0.11.0.linux.x86_64.tar.gz", "b7af85e41cc99489dcc21d66c6d5f3685138f06d34651e6d34b42ec6d54fe6f6", "tar.gz", "shellcheck-v0.11.0/shellcheck"},
			"linux/arm64":  {gh + "koalaman/shellcheck/releases/download/v0.11.0/shellcheck-v0.11.0.linux.aarch64.tar.gz", "68a8133197a50beb8803f8d42f9908d1af1c5540d4bb05fdfca8c1fa47decefc", "tar.gz", "shellcheck-v0.11.0/shellcheck"},
			"darwin/amd64": {gh + "koalaman/shellcheck/releases/download/v0.11.0/shellcheck-v0.11.0.darwin.x86_64.tar.gz", "c2c15e08df0e8fbc374c335b230a7ee958c313fa5714817a59aa59f1aa594f51", "tar.gz", "shellcheck-v0.11.0/shellcheck"},
			"darwin/arm64": {gh + "koalaman/shellcheck/releases/download/v0.11.0/shellcheck-v0.11.0.darwin.aarch64.tar.gz", "339b930feb1ea764467013cc1f72d09cd6b869ebf1013296ba9055ab2ffbd26f", "tar.gz", "shellcheck-v0.11.0/shellcheck"},
		},
	},
	{
		Tool: "biome", Version: "2.6.11", License: "MIT OR Apache-2.0",
		ChecksumSource: "SHA-256 digests GitHub computed for the upstream release assets, read on 2026-12-15; upstream publishes no checksum file",
		Assets: map[string]Asset{
			"linux/amd64":   {gh + "biomejs/biome/releases/download/%40biomejs%2Fbiome%402.6.11/biome-linux-x64", "c94c3ec02725db5bbeef2904990238f0321e8ba7c6a9f98b94f294719b0d3173", "raw", ""},
			"linux/arm64":   {gh + "biomejs/biome/releases/download/%40biomejs%2Fbiome%402.6.11/biome-linux-arm64", "d79702c12ec362865d8865a0ab4932797bb337bf3ab71377180bd7a174a0057e", "raw", ""},
			"darwin/amd64":  {gh + "biomejs/biome/releases/download/%40biomejs%2Fbiome%402.6.11/biome-darwin-x64", "5f0719892639cbc60736db80f904a17dfbe678ac8828400c2aa6f568cae2f8ed", "raw", ""},
			"darwin/arm64":  {gh + "biomejs/biome/releases/download/%40biomejs%2Fbiome%402.6.11/biome-darwin-arm64", "d8242c51befc5685867cf6d103455e67a54a3de203f2287887806a95352f3f2b", "raw", ""},
			"windows/amd64": {gh + "biomejs/biome/releases/download/%40biomejs%2Fbiome%402.6.11/biome-win32-x64.exe", "e9d5bfdb7fbcad553b1b3633b2001c6bba7d0c231c59618aaca8e749d3b7eb07", "raw", ""},
			"windows/arm64": {gh + "biomejs/biome/releases/download/%40biomejs%2Fbiome%402.6.11/biome-win32-arm64.exe", "ff540c335813319ad8e1b6f060b29aada0868199ba3f2d4ccc8a0f348289a186", "raw", ""},
		},
	},
	{
		Tool: "squawk", Version: "2.75.0", License: "Apache-2.0",
		ChecksumSource: "SHA-256 digests GitHub computed for the upstream release assets, read on 2026-12-15",
		Assets: map[string]Asset{
			"linux/amd64":   {gh + "sbdchd/squawk/releases/download/v2.75.0/squawk-linux-x64", "def514307e277cb4cd3a9de2c5c7b8eb1b600d02466afe45266b55737a2d6cc0", "raw", ""},
			"linux/arm64":   {gh + "sbdchd/squawk/releases/download/v2.75.0/squawk-linux-arm64", "75deab7c0b2982f6806fdde1ba03d7505d06d5c906e34793d985177351d48b77", "raw", ""},
			"darwin/amd64":  {gh + "sbdchd/squawk/releases/download/v2.75.0/squawk-darwin-x64", "d688d4940b29f08a138ffe5a133e781593d790c2b5f8f301865ddbcc4c90fc2f", "raw", ""},
			"darwin/arm64":  {gh + "sbdchd/squawk/releases/download/v2.75.0/squawk-darwin-arm64", "7bf59e81ba20e523cf31bfad4cb2664fec300456bf9014b35cba6d49e5d5c5aa", "raw", ""},
			"windows/amd64": {gh + "sbdchd/squawk/releases/download/v2.75.0/squawk-windows-x64.exe", "5fcc08221ea16a1cca8747c7b2f806898150f07588e680682f829711d85ea249", "raw", ""},
		},
	},
	{
		Tool: "mago", Version: "1.66.3", License: "MIT OR Apache-2.0",
		ChecksumSource: "SHA-256 digests GitHub computed for the upstream release assets, read on 2026-12-15",
		Assets: map[string]Asset{
			"linux/amd64":   {gh + "carthage-software/mago/releases/download/1.66.3/mago-1.66.3-x86_64-unknown-linux-musl.tar.gz", "c70669d844e53373ced08bcfac72a029c630c7beaa9a851bb528c943adc75552", "tar.gz", "mago-1.66.3-x86_64-unknown-linux-musl/mago"},
			"linux/arm64":   {gh + "carthage-software/mago/releases/download/1.66.3/mago-1.66.3-aarch64-unknown-linux-musl.tar.gz", "addd585ecb47770f9922485638484752b7fc783cf43d6688b3a781d41b0d13c1", "tar.gz", "mago-1.66.3-aarch64-unknown-linux-musl/mago"},
			"darwin/amd64":  {gh + "carthage-software/mago/releases/download/1.66.3/mago-1.66.3-x86_64-apple-darwin.tar.gz", "59580a1267bcbcbeca6e5559d1f3ec93c7b762d39a148f9df9ea252e913c7b02", "tar.gz", "mago-1.66.3-x86_64-apple-darwin/mago"},
			"darwin/arm64":  {gh + "carthage-software/mago/releases/download/1.66.3/mago-1.66.3-aarch64-apple-darwin.tar.gz", "df0f2a1c655227de7180c3b4d32d6d76552e39fe168976ca5c8d0b3e0dddb7ce", "tar.gz", "mago-1.66.3-aarch64-apple-darwin/mago"},
			"windows/amd64": {gh + "carthage-software/mago/releases/download/1.66.3/mago-1.66.3-x86_64-pc-windows-msvc.zip", "1ed2f9ff0eb15a6bf9b35868a9d8a6d45b97c6093e45cafebf57066d3aaf0c02", "zip", "mago-1.66.3-x86_64-pc-windows-msvc/mago.exe"},
		},
	},
	{
		Tool: "vacuum", Version: "0.43.0", License: "MIT",
		ChecksumSource: "SHA-256 digests GitHub computed for the upstream release assets, read on 2026-12-15",
		Assets: map[string]Asset{
			"linux/amd64":   {gh + "daveshanley/vacuum/releases/download/v0.43.0/vacuum_0.43.0_linux_x86_64.tar.gz", "dda7f381ad4429b0a788b888e646989554246c0116e93b7cf577b1ed1e8864c5", "tar.gz", "vacuum"},
			"linux/arm64":   {gh + "daveshanley/vacuum/releases/download/v0.43.0/vacuum_0.43.0_linux_arm64.tar.gz", "28994fff7f72ddb9bc3db693ac02bd02bd10673d2d4bb5a1e11bf1a0a3c62feb", "tar.gz", "vacuum"},
			"darwin/amd64":  {gh + "daveshanley/vacuum/releases/download/v0.43.0/vacuum_0.43.0_darwin_x86_64.tar.gz", "0bba67c8d4a213dbfd57c0355c3fe79eb0bf5eee059b781e9e515adc0c375851", "tar.gz", "vacuum"},
			"darwin/arm64":  {gh + "daveshanley/vacuum/releases/download/v0.43.0/vacuum_0.43.0_darwin_arm64.tar.gz", "f98de69865bcf87fa0f04635ed1e086e0a7f15e81a3d5117a2343a3cb592c262", "tar.gz", "vacuum"},
			"windows/amd64": {gh + "daveshanley/vacuum/releases/download/v0.43.0/vacuum_0.43.0_windows_x86_64.tar.gz", "75fc30b50ef3e0e2e2b6e888587cd322ea8aba3959e5e3387a1db613e2411b61", "tar.gz", "vacuum.exe"},
		},
	},
	{
		Tool: "kube-linter", Version: "0.8.3", License: "Apache-2.0",
		ChecksumSource: "SHA-256 digests GitHub computed for the upstream release assets, read on 2026-12-15",
		Assets: map[string]Asset{
			"linux/amd64":   {gh + "stackrox/kube-linter/releases/download/v0.8.3/kube-linter-linux.tar.gz", "1a6d8419b11971372971fdbc22682b684ebfb7cf1c39591662d1b6ca736c41df", "tar.gz", "kube-linter"},
			"linux/arm64":   {gh + "stackrox/kube-linter/releases/download/v0.8.3/kube-linter-linux_arm64.tar.gz", "802e1b09eabd08f6f0a060a6b8ab2bf7bc7e6bf4f673bb2692303704c84b3e22", "tar.gz", "kube-linter"},
			"darwin/amd64":  {gh + "stackrox/kube-linter/releases/download/v0.8.3/kube-linter-darwin.tar.gz", "c62e8af3c9df2557c7a3922119ea1b35597794737d1ccad493f63a0d66e7b8fc", "tar.gz", "kube-linter"},
			"darwin/arm64":  {gh + "stackrox/kube-linter/releases/download/v0.8.3/kube-linter-darwin_arm64.tar.gz", "6e3443a8ff8625a9fc31a38682c783988d7559018f7ff707a4f8c77c18c92f14", "tar.gz", "kube-linter"},
			"windows/amd64": {gh + "stackrox/kube-linter/releases/download/v0.8.3/kube-linter-windows.tar.gz", "27132f8505d156e3877c6235970f567f47bedf11102f79fd6780d4ab536f6525", "tar.gz", "kube-linter.exe"},
		},
	},
	{
		Tool: "jscpd", Version: "5.4.3", License: "MIT",
		ChecksumSource: "SHA-256 digests GitHub computed for the upstream release assets, read on 2026-12-15",
		Assets: map[string]Asset{
			"linux/amd64":   {gh + "kucherenko/jscpd/releases/download/v5.4.3/jscpd-linux-x64-gnu.tar.gz", "a19d719331b21a047a7537f982566dabcf6d6e5f51581c3b80d9c420979cc92c", "tar.gz", "jscpd"},
			"linux/arm64":   {gh + "kucherenko/jscpd/releases/download/v5.4.3/jscpd-linux-arm64-gnu.tar.gz", "221a62a254ab4cc42f26e076943ca79ecd311ae41646a76a08e4b790ed8c5fbe", "tar.gz", "jscpd"},
			"darwin/amd64":  {gh + "kucherenko/jscpd/releases/download/v5.4.3/jscpd-darwin-x64.tar.gz", "7e5b81a0b30f1d261bf9cd8d8e72be43f0ce55a54a9374f1111123bb29362362", "tar.gz", "jscpd"},
			"darwin/arm64":  {gh + "kucherenko/jscpd/releases/download/v5.4.3/jscpd-darwin-arm64.tar.gz", "e119c4c5388118ad348a799c478589f7ad0fa707c0b7c819d6febc94f6f98522", "tar.gz", "jscpd"},
			"windows/amd64": {gh + "kucherenko/jscpd/releases/download/v5.4.3/jscpd-windows-x64-msvc.tar.gz", "1e9416d179c54cbaf1f8854c764b2bc774a1a15850043160b7e58e63948ffb9d", "tar.gz", "jscpd.exe"},
		},
	},
	{
		Tool: "cargo-mutants", Version: "27.1.0", License: "MIT",
		ChecksumSource: "SHA-256 digests GitHub computed for the upstream release assets, read on 2026-12-16; upstream publishes no ARM build",
		Assets: map[string]Asset{
			"linux/amd64":   {gh + "sourcefrog/cargo-mutants/releases/download/v27.1.0/cargo-mutants-x86_64-unknown-linux-gnu.tar.gz", "dfe6dc37d0342c891d2829b5a695aa57c2d0edecef7e7d0399a30cc6e206411e", "tar.gz", "cargo-mutants"},
			"darwin/amd64":  {gh + "sourcefrog/cargo-mutants/releases/download/v27.1.0/cargo-mutants-x86_64-apple-darwin.tar.gz", "7109a9e9673fe0b977f622e6f32383b6d1cbbf3fbb63b7c30db3267462c74670", "tar.gz", "cargo-mutants"},
			"windows/amd64": {gh + "sourcefrog/cargo-mutants/releases/download/v27.1.0/cargo-mutants-x86_64-pc-windows-msvc.zip", "2a2f00e47d4b458262a41501b0820aa26015fd35779903d2c8b30b2993f36791", "zip", "cargo-mutants.exe"},
		},
	},
	{
		Tool: "cosign", Version: "3.1.6", License: "Apache-2.0",
		ChecksumSource: "SHA-256 digests GitHub computed for the upstream release assets, read on 2026-12-16",
		Assets: map[string]Asset{
			"linux/amd64":   {gh + "sigstore/cosign/releases/download/v3.1.6/cosign-linux-amd64", "318a99ade4156a0c4113aa983b46c0a0830fa7896a096c63121ee47b610a94c6", "raw", ""},
			"linux/arm64":   {gh + "sigstore/cosign/releases/download/v3.1.6/cosign-linux-arm64", "bbb2ebc765f483cf9fac42da8763dddc2b55b350ee12ea0c44a520a6d6d52334", "raw", ""},
			"darwin/amd64":  {gh + "sigstore/cosign/releases/download/v3.1.6/cosign-darwin-amd64", "a91eebd5824c1d40a2f3fb730a65f470ec0acf99e5c63dc7b79c322eeb9b5549", "raw", ""},
			"darwin/arm64":  {gh + "sigstore/cosign/releases/download/v3.1.6/cosign-darwin-arm64", "0ce6045c42e9f21427b3a8b70d54b130ca35cdd88a38358cc303fc6fec7366ba", "raw", ""},
			"windows/amd64": {gh + "sigstore/cosign/releases/download/v3.1.6/cosign-windows-amd64.exe", "0a5abb35f16b18266d6f3991cb69f8933c4449c1eafb475ae57bde554b273ddf", "raw", ""},
		},
	},
	{
		Tool: "k6", Version: "2.4.0", License: "AGPL-3.0",
		ChecksumSource: "SHA-256 digests GitHub computed for the upstream release assets, read on 2026-12-16",
		Assets: map[string]Asset{
			"linux/amd64":   {gh + "grafana/k6/releases/download/v2.4.0/k6-v2.4.0-linux-amd64.tar.gz", "5a5ecf23529ccf93135bc7e5b0c1cd5126ecf5f2672e22eed1556a0ab74abb87", "tar.gz", "k6-v2.4.0-linux-amd64/k6"},
			"linux/arm64":   {gh + "grafana/k6/releases/download/v2.4.0/k6-v2.4.0-linux-arm64.tar.gz", "7bb415f59d81ad649a86f6da6b3e1bd2e4e64e84909deef13e9bca70608abccb", "tar.gz", "k6-v2.4.0-linux-arm64/k6"},
			"darwin/amd64":  {gh + "grafana/k6/releases/download/v2.4.0/k6-v2.4.0-macos-amd64.zip", "e4ab42bf4546fb13d54008dee1d018a37ff74f74536da27496c12cc1dfedfd59", "zip", "k6-v2.4.0-macos-amd64/k6"},
			"darwin/arm64":  {gh + "grafana/k6/releases/download/v2.4.0/k6-v2.4.0-macos-arm64.zip", "5715745adf4e5ebc92965b26b7785e54e685a370466448cb587b383330a24f20", "zip", "k6-v2.4.0-macos-arm64/k6"},
			"windows/amd64": {gh + "grafana/k6/releases/download/v2.4.0/k6-v2.4.0-windows-amd64.zip", "aaa90b3afc336faf90172c7addf45c4f41305f6f188e3d564f79466e80ac68e3", "zip", "k6-v2.4.0-windows-amd64/k6.exe"},
		},
	},
	{
		Tool: "swiftlint", Version: "0.65.1", License: "MIT",
		ChecksumSource: "SHA-256 digests GitHub computed for the upstream release assets, read on 2026-12-17; the Linux binary is the static build",
		Assets: map[string]Asset{
			"linux/amd64":   {gh + "realm/SwiftLint/releases/download/0.65.1/swiftlint_linux_amd64.zip", "caeed6f4a679c35539ffaf124f6c4ab4a8416917f7d8796279dc52b74026059d", "zip", "swiftlint-static"},
			"linux/arm64":   {gh + "realm/SwiftLint/releases/download/0.65.1/swiftlint_linux_arm64.zip", "9ffa52f478e6d8eb485d37d14715ffac90abc81c58f3370d598bf75be05605f8", "zip", "swiftlint-static"},
			"darwin/amd64":  {gh + "realm/SwiftLint/releases/download/0.65.1/portable_swiftlint.zip", "c1e429b0599cf1b516f369a2d9ec04eaf0e436f3c12b637df8851fa52ff694d0", "zip", "swiftlint"},
			"darwin/arm64":  {gh + "realm/SwiftLint/releases/download/0.65.1/portable_swiftlint.zip", "c1e429b0599cf1b516f369a2d9ec04eaf0e436f3c12b637df8851fa52ff694d0", "zip", "swiftlint"},
			"windows/amd64": {gh + "realm/SwiftLint/releases/download/0.65.1/SwiftLint.amd64.zip", "7bc65a2eb0829cb16c358ec1725577b9dbd2bb987e924193f1e12f45b458e074", "zip", "swiftlint.exe"},
		},
	},
	{
		Tool: "scorecard", Version: "5.7.0", License: "Apache-2.0",
		ChecksumSource: "SHA-256 digests GitHub computed for the upstream release assets, read on 2026-12-16",
		Assets: map[string]Asset{
			"linux/amd64":   {gh + "ossf/scorecard/releases/download/v5.7.0/scorecard_5.7.0_linux_amd64.tar.gz", "3b08ec0a8681806c3e744ec9210742a502c7d66f06f25523b70f7128738235d3", "tar.gz", "scorecard"},
			"linux/arm64":   {gh + "ossf/scorecard/releases/download/v5.7.0/scorecard_5.7.0_linux_arm64.tar.gz", "4e1e472e629689aff5877ddf160e3df0d0bc9a94694342d91b17a5f3f83581e2", "tar.gz", "scorecard"},
			"darwin/amd64":  {gh + "ossf/scorecard/releases/download/v5.7.0/scorecard_5.7.0_darwin_amd64.tar.gz", "d996794804b497d8bb267b8e7c6d5d91416437218cfbae97ecf85c7030c103dc", "tar.gz", "scorecard"},
			"darwin/arm64":  {gh + "ossf/scorecard/releases/download/v5.7.0/scorecard_5.7.0_darwin_arm64.tar.gz", "5b9d68508787a16edadabc9559743d0ef8388b730dbccaaf3052788947050202", "tar.gz", "scorecard"},
			"windows/amd64": {gh + "ossf/scorecard/releases/download/v5.7.0/scorecard_5.7.0_windows_amd64.tar.gz", "f050ec52248c434764e4f2228cba150151568b8bcc1c2b095d027afe0c32bea2", "tar.gz", "scorecard.exe"},
		},
	},
	{
		Tool: "cargo-deny", Version: "0.22.3", License: "MIT OR Apache-2.0",
		ChecksumSource: "SHA-256 digests GitHub computed for the upstream release assets, read on 2026-12-15; upstream publishes no macOS Intel build",
		Assets: map[string]Asset{
			"linux/amd64":   {gh + "EmbarkStudios/cargo-deny/releases/download/0.22.3/cargo-deny-0.22.3-x86_64-unknown-linux-musl.tar.gz", "f035cdae94653ba549241b4ef9e442b35649e9f7f5c1ee462381571763a9ff8c", "tar.gz", "cargo-deny-0.22.3-x86_64-unknown-linux-musl/cargo-deny"},
			"linux/arm64":   {gh + "EmbarkStudios/cargo-deny/releases/download/0.22.3/cargo-deny-0.22.3-aarch64-unknown-linux-musl.tar.gz", "7058ed596d0c395c793f8b9da2a5f9c1701bcf80988bead0e3774b30fc15b68d", "tar.gz", "cargo-deny-0.22.3-aarch64-unknown-linux-musl/cargo-deny"},
			"darwin/arm64":  {gh + "EmbarkStudios/cargo-deny/releases/download/0.22.3/cargo-deny-0.22.3-aarch64-apple-darwin.tar.gz", "be9bf38764d7b87998a27cd1897e507161bd6ac18fca12609cb292b6853ba4c9", "tar.gz", "cargo-deny-0.22.3-aarch64-apple-darwin/cargo-deny"},
			"windows/amd64": {gh + "EmbarkStudios/cargo-deny/releases/download/0.22.3/cargo-deny-0.22.3-x86_64-pc-windows-msvc.tar.gz", "244ce1116e926a0c16dec32fffcaac92f6580c14768c8609c3be6861291d724c", "tar.gz", "cargo-deny-0.22.3-x86_64-pc-windows-msvc/cargo-deny.exe"},
		},
	},
	{
		Tool: "lychee", Version: "0.24.2", License: "MIT OR Apache-2.0",
		ChecksumSource: "SHA-256 digests GitHub computed for the upstream release assets, read on 2026-12-15",
		Assets: map[string]Asset{
			"linux/amd64":   {gh + "lycheeverse/lychee/releases/download/lychee-v0.24.2/lychee-x86_64-unknown-linux-musl.tar.gz", "73657a111819a30c47c08352896796f23d64e4eb2b3ed39b6d32149241566fc5", "tar.gz", "lychee-x86_64-unknown-linux-musl/lychee"},
			"linux/arm64":   {gh + "lycheeverse/lychee/releases/download/lychee-v0.24.2/lychee-aarch64-unknown-linux-musl.tar.gz", "5d0b0e3aeab240f41920c633a6eaf97599be6eedda034b36e858ede7dba5e535", "tar.gz", "lychee-aarch64-unknown-linux-musl/lychee"},
			"darwin/amd64":  {gh + "lycheeverse/lychee/releases/download/lychee-v0.24.2/lychee-x86_64-apple-darwin.tar.gz", "887503a9cff667d322b8d0892b40bf49976eb9507af8483220a3706cdad55978", "tar.gz", "lychee-x86_64-apple-darwin/lychee"},
			"darwin/arm64":  {gh + "lycheeverse/lychee/releases/download/lychee-v0.24.2/lychee-aarch64-apple-darwin.tar.gz", "c9d3740ea2d891854d37116c9fba840f37b6e7c89d330e7db84ac333631c4977", "tar.gz", "lychee-aarch64-apple-darwin/lychee"},
			"windows/amd64": {gh + "lycheeverse/lychee/releases/download/lychee-v0.24.2/lychee-x86_64-pc-windows-msvc.zip", "32975d1493ee1a975d6bb41e4fb56fe419cb442ded628bb772ba2e614acfacad", "zip", "lychee-x86_64-pc-windows-msvc/lychee.exe"},
		},
	},
	{
		Tool: "vale", Version: "3.31.0", License: "MIT",
		ChecksumSource: "checksums file published with the upstream release",
		Assets: map[string]Asset{
			"linux/amd64":   {gh + "errata-ai/vale/releases/download/v3.31.0/vale_3.31.0_Linux_64-bit.tar.gz", "78a1eb4c3ba135e90867cad31d4c3833aa14fb996a1ac1c8c15b1bdadf95c407", "tar.gz", "vale"},
			"linux/arm64":   {gh + "errata-ai/vale/releases/download/v3.31.0/vale_3.31.0_Linux_arm64.tar.gz", "629043e627a97d05001d1a81bf5dde2b8aa338428d126b233c070273a4f61be0", "tar.gz", "vale"},
			"darwin/amd64":  {gh + "errata-ai/vale/releases/download/v3.31.0/vale_3.31.0_macOS_64-bit.tar.gz", "a8bd4e7a1fd1c812d07b77f96c45939b9df1d2b5230ff8ec7bf9cbafe579593e", "tar.gz", "vale"},
			"darwin/arm64":  {gh + "errata-ai/vale/releases/download/v3.31.0/vale_3.31.0_macOS_arm64.tar.gz", "4571cb8807e5fd5e008f1ac2c57ef390c699dd73936024328383952e8fc37e20", "tar.gz", "vale"},
			"windows/amd64": {gh + "errata-ai/vale/releases/download/v3.31.0/vale_3.31.0_Windows_64-bit.zip", "414c2baf39a70fa38c326bc39bc9b34c5aa78aa2a0e1bb28750ea5ff0bbe4aba", "zip", "vale.exe"},
			"windows/arm64": {gh + "errata-ai/vale/releases/download/v3.31.0/vale_3.31.0_Windows_arm64.zip", "521bcc94fd626ab885331c3a4ff5f2bcd219b2c5fa6b2ed7f782bdf6204f1277", "zip", "vale.exe"},
		},
	},
	{
		Tool: "oasdiff", Version: "1.45.0", License: "Apache-2.0",
		ChecksumSource: "checksums.txt published with the upstream release",
		Assets: map[string]Asset{
			"linux/amd64":   {gh + "oasdiff/oasdiff/releases/download/v1.45.0/oasdiff_1.45.0_linux_amd64.tar.gz", "faf630348c2618d855cefa27ecb3b35dd72e3cc4b8d938b9bc3a6cc2689c7d38", "tar.gz", "oasdiff"},
			"linux/arm64":   {gh + "oasdiff/oasdiff/releases/download/v1.45.0/oasdiff_1.45.0_linux_arm64.tar.gz", "9bbc15588478aedc5d3741b03700d2b681fa7d204b0bdd6d51cbecc99d0c83ed", "tar.gz", "oasdiff"},
			"darwin/amd64":  {gh + "oasdiff/oasdiff/releases/download/v1.45.0/oasdiff_1.45.0_darwin_all.tar.gz", "9a3051adbe02293c482a56e52a4ff07b28cc4d7073a8ca25e2141205321b0962", "tar.gz", "oasdiff"},
			"darwin/arm64":  {gh + "oasdiff/oasdiff/releases/download/v1.45.0/oasdiff_1.45.0_darwin_all.tar.gz", "9a3051adbe02293c482a56e52a4ff07b28cc4d7073a8ca25e2141205321b0962", "tar.gz", "oasdiff"},
			"windows/amd64": {gh + "oasdiff/oasdiff/releases/download/v1.45.0/oasdiff_1.45.0_windows_amd64.tar.gz", "886eb29a7599ea03c111c34093c47aca42566977acf88e6161515884f95b6e47", "tar.gz", "oasdiff.exe"},
			"windows/arm64": {gh + "oasdiff/oasdiff/releases/download/v1.45.0/oasdiff_1.45.0_windows_arm64.tar.gz", "d71a8923d696c091773a0fc75dc1d39c6ceb7c89121e12331c05512cf920269d", "tar.gz", "oasdiff.exe"},
		},
	},
}

func Releases() []Release { return releases }

func Find(tool string) (Release, bool) {
	for _, r := range releases {
		if r.Tool == tool {
			return r, true
		}
	}
	return Release{}, false
}
