use super::*;
use services::Installation;
use std::collections::BTreeMap;

pub struct Profile {
    pub args: Args,
    pub enabled: bool,
    pub removed: bool,
}

pub type Profiles = BTreeMap<String, Profile>;
const COUNT: &str = "MONITOR_PROFILE_COUNT";

pub fn path() -> PathBuf {
    default_config_path(DEFAULT_SERVICE_NAME)
}

pub fn fields(args: &Args) -> HashMap<String, String> {
    HashMap::from([
        ("MONITOR_SERVICE_NAME".into(), args.service_name.clone()),
        ("MONITOR_SERVER".into(), args.server.clone()),
        ("MONITOR_TOKEN".into(), args.token.clone()),
        ("MONITOR_INTERVAL".into(), args.interval.to_string()),
        ("MONITOR_IFACE".into(), args.ifaces.spec().to_owned()),
        ("MONITOR_INSECURE".into(), u8::from(args.insecure).to_string()),
    ])
}

pub fn encode(profiles: &Profiles) -> Result<String> {
    let mut text = format!("{COUNT}={}\n", profiles.len());
    for (index, profile) in profiles.values().enumerate() {
        let mut values = BTreeMap::from_iter(fields(&profile.args));
        values.insert("MONITOR_ENABLED".into(), profile.enabled.to_string());
        values.insert("MONITOR_REMOVED".into(), profile.removed.to_string());
        text.push('\n');
        for (key, value) in values {
            validate_config_value(&key, &value)?;
            text.push_str(&format!("MONITOR_{index}_{}={value}\n", &key[8..]));
        }
    }
    Ok(text)
}

fn insert(
    profiles: &mut Profiles,
    name: &str,
    values: HashMap<String, String>,
    enabled: bool,
    removed: bool,
) -> Result<()> {
    let key = name.to_ascii_lowercase();
    if profiles.contains_key(&key) {
        bail!("duplicate connection name: {name}");
    }
    if !values.contains_key("MONITOR_TOKEN") || !values.contains_key("MONITOR_SERVER") {
        bail!("missing credentials for {name}");
    }
    let args = parse_options(["--service-name".into(), name.to_owned()], Some(&values), None)?;
    profiles.insert(key, Profile { args, enabled: enabled && !removed, removed });
    Ok(())
}

fn decode(values: &HashMap<String, String>) -> Result<Profiles> {
    let count: usize = values.get(COUNT).context("missing profile count")?.parse()?;
    if count == 0 || count > values.len() {
        bail!("invalid profile count");
    }
    let mut profiles = Profiles::new();
    for index in 0..count {
        let prefix = format!("MONITOR_{index}_");
        let group: HashMap<_, _> = values
            .iter()
            .filter_map(|(key, value)| {
                key.strip_prefix(&prefix).map(|suffix| (format!("MONITOR_{suffix}"), value.clone()))
            })
            .collect();
        let name = group.get("MONITOR_SERVICE_NAME").context("missing profile name")?.clone();
        let enabled = parse_bool(group.get("MONITOR_ENABLED").context("missing enabled flag")?)?;
        let removed = group.get("MONITOR_REMOVED").map(|v| parse_bool(v)).transpose()?.unwrap_or(false);
        insert(&mut profiles, &name, group, enabled, removed)?;
    }
    Ok(profiles)
}

pub fn shared(file: &Path) -> Result<Option<Profiles>> {
    if !file.try_exists()? {
        return Ok(None);
    }
    let values = read_config(file)?;
    values.contains_key(COUNT).then(|| decode(&values)).transpose()
}

pub fn defaults(name: &str) -> Result<HashMap<String, String>> {
    if let Some(all) = shared(&path())? {
        return Ok(all.get(&name.to_ascii_lowercase()).map(|p| fields(&p.args)).unwrap_or_default());
    }
    let file = default_config_path(name);
    if file.try_exists()? {
        read_config(&file)
    } else {
        Ok(HashMap::new())
    }
}

pub fn select(file: &Path, name: &str) -> Result<HashMap<String, String>> {
    let values = read_config(file)?;
    if !values.contains_key(COUNT) {
        return Ok(values);
    }
    Ok(decode(&values)?.get(&name.to_ascii_lowercase()).map(|p| fields(&p.args)).unwrap_or_default())
}

fn migrate(file_path: &Path, entries: &[Installation]) -> Result<Profiles> {
    if let Some(existing) = shared(file_path)? {
        return Ok(existing);
    }
    let mut profiles = Profiles::new();
    let mut sources = std::collections::HashSet::new();
    for entry in entries {
        let source = entry.config.canonicalize()?.to_string_lossy().to_lowercase();
        if !sources.insert(source) {
            bail!(
                "multiple services share {}. Resolve the legacy name collision before migration",
                entry.config.display()
            );
        }
        let values = read_config(&entry.config)
            .with_context(|| format!("read {} for {}", entry.config.display(), entry.name))?;
        if values.get("MONITOR_SERVICE_NAME").is_some_and(|name| !name.eq_ignore_ascii_case(&entry.name)) {
            bail!("conflicting legacy config {} for {}", entry.config.display(), entry.name);
        }
        insert(&mut profiles, &entry.name, values, entry.running, false)?;
    }
    // Keep configurations left by an uninstall, without starting them.
    for item in fs::read_dir(file_path.parent().context("missing configuration directory")?)? {
        let file = item?.path();
        if !file.extension().is_some_and(|e| e.eq_ignore_ascii_case("env")) || !file.is_file() {
            continue;
        }
        if entries.iter().any(|entry| entry.config.as_os_str().eq_ignore_ascii_case(file.as_os_str())) {
            continue;
        }
        let values = read_config(&file)?;
        let name = values
            .get("MONITOR_SERVICE_NAME")
            .cloned()
            .or_else(|| (file == file_path).then(|| DEFAULT_SERVICE_NAME.to_owned()));
        if let Some(name) = name {
            if !profiles.contains_key(&name.to_ascii_lowercase()) {
                insert(&mut profiles, &name, values, false, true)?;
            }
        }
    }
    Ok(profiles)
}

pub fn prepare(options: Vec<String>, entries: &[Installation]) -> Result<Profiles> {
    let mut profiles = migrate(&path(), entries)?;
    if !options.is_empty() || profiles.is_empty() {
        let args = parse_options(options, None, Some(&profiles))?;
        profiles
            .insert(args.service_name.to_ascii_lowercase(), Profile { args, enabled: true, removed: false });
    } else if profiles.values().all(|p| p.removed) {
        let profile = profiles.get_mut(DEFAULT_SERVICE_NAME);
        if let Some(p) = profile {
            p.enabled = true;
            p.removed = false;
        } else if profiles.len() == 1 {
            for p in profiles.values_mut() {
                p.enabled = true;
                p.removed = false;
            }
        } else {
            bail!("specify --service-name to reinstall a saved profile");
        }
    }
    validate(&profiles)?;
    Ok(profiles)
}

fn validate(profiles: &Profiles) -> Result<()> {
    for profile in profiles.values().filter(|p| p.enabled) {
        let args = &profile.args;
        let url = ws_url(&args.server, args.insecure)?;
        authorized(&url, &args.token)
            .with_context(|| format!("invalid settings for {}", args.service_name))?;
    }
    Ok(())
}

pub fn active(profiles: Profiles) -> Result<Vec<Args>> {
    validate(&profiles)?;
    Ok(profiles.into_values().filter(|p| p.enabled).map(|p| p.args).collect())
}

pub fn service_args(options: Vec<String>, name: &str) -> Result<Vec<Args>> {
    let file = options
        .windows(2)
        .find(|pair| pair[0] == "--config")
        .map(|pair| PathBuf::from(&pair[1]))
        .unwrap_or_else(|| default_config_path(name));
    if let Some(profiles) = shared(&file)? {
        return active(profiles);
    }
    Ok(vec![parse_options(options, None, None)?])
}

pub async fn run(connections: Vec<Args>, mut shutdown: watch::Receiver<bool>) -> Result<()> {
    let mut tasks = tokio::task::JoinSet::new();
    for args in connections {
        tasks.spawn(CONNECTION.scope(args.service_name.clone(), run_agent(args, shutdown.clone())));
    }
    if tasks.is_empty() && !*shutdown.borrow() {
        let _ = shutdown.changed().await;
    }
    while let Some(result) = tasks.join_next().await {
        result??;
    }
    Ok(())
}

pub fn manage(operation: &str, options: Vec<String>) -> Result<()> {
    let _lock = install_lock()?;
    let name = parse_service_name(options.iter().cloned())?;
    let named = options.iter().any(|arg| arg == "--service-name");
    let shared = if named { shared(&path())? } else { None };
    let target = if shared.is_some() { DEFAULT_SERVICE_NAME } else { &name };
    let command = open_service(target, ServiceAccess::QUERY_CONFIG)?.query_config()?.executable_path;
    if services::installation(target, &command, false)?.is_none() {
        bail!("{target} is not an installed monitor agent");
    }
    if let Some(mut profiles) = shared {
        let profile = profiles.get_mut(&name.to_ascii_lowercase()).context("unknown connection")?;
        if profile.removed {
            bail!("connection was uninstalled, run install to restore it");
        }
        if operation == "status" {
            println!("{name}: {}", if profile.enabled { "enabled" } else { "disabled" });
            return status_service(DEFAULT_SERVICE_NAME);
        }
        profile.enabled = operation == "start";
        profile.removed = operation == "uninstall";
        validate(&profiles)?;
        let content = encode(&profiles)?;
        let old = fs::read(path())?;
        let running =
            open_service(DEFAULT_SERVICE_NAME, ServiceAccess::QUERY_STATUS)?.query_status()?.current_state
                != ServiceState::Stopped;
        if running {
            stop_service(DEFAULT_SERVICE_NAME)?;
        }
        let update = (|| -> Result<()> {
            write_private(&path(), content.as_bytes())?;
            if profiles.values().all(|p| p.removed) {
                uninstall_service(DEFAULT_SERVICE_NAME)?;
            } else if running || operation == "start" {
                start_and_wait(DEFAULT_SERVICE_NAME)?;
            }
            Ok(())
        })();
        if let Err(error) = update {
            write_private(&path(), &old)?;
            if running {
                start_and_wait(DEFAULT_SERVICE_NAME)?;
            }
            return Err(error);
        }
        return Ok(());
    }
    match operation {
        "start" => start_service(&name),
        "stop" => stop_service(&name),
        "uninstall" => uninstall_service(&name),
        _ => status_service(&name),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn migration_imports_external_configs_once_and_rejects_collisions() {
        let root = std::env::temp_dir().join(format!("agent-test-{}", std::process::id()));
        fs::create_dir(&root).unwrap();
        let default = root.join("agent.env");
        let other = root.join("custom path.ini");
        for (file, token) in [(&default, "first"), (&other, "second")] {
            fs::write(file, format!("MONITOR_SERVER=https://example.org\nMONITOR_TOKEN={token}\n")).unwrap();
        }
        let mut entries = [
            Installation { name: DEFAULT_SERVICE_NAME.into(), config: default.clone(), running: true },
            Installation { name: "backup".into(), config: default.clone(), running: false },
        ];
        assert!(migrate(&default, &entries).is_err());
        entries[1].config = other.clone();
        let profiles = migrate(&default, &entries).unwrap();
        assert!(profiles[DEFAULT_SERVICE_NAME].enabled);
        assert!(!profiles["backup"].enabled);
        fs::write(&default, encode(&profiles).unwrap()).unwrap();
        fs::remove_file(other).unwrap();
        let restored = migrate(&default, &entries).unwrap();
        assert_eq!(restored["backup"].args.token, "second");
        fs::remove_file(default).unwrap();
        fs::remove_dir(root).unwrap();
    }

    fn legacy(token: &str) -> HashMap<String, String> {
        parse_config(&format!("MONITOR_SERVER=https://example.org\r\nMONITOR_TOKEN={token}\r\nMONITOR_NICS=Ethernet\nMONITOR_INTERVAL=7\n"), Path::new("legacy.env")).unwrap()
    }

    #[test]
    fn merged_profiles_preserve_aliases_tokens_and_disabled_state() {
        let mut profiles = Profiles::new();
        insert(&mut profiles, DEFAULT_SERVICE_NAME, legacy("one=="), true, false).unwrap();
        insert(&mut profiles, "agent", legacy("two"), false, false).unwrap();
        assert!(insert(&mut profiles, "AGENT", legacy("three"), true, false).is_err());
        let text = encode(&profiles).unwrap();
        let saved = decode(&parse_config(&text, Path::new("agent.env")).unwrap()).unwrap();
        assert_eq!(saved["agent"].args.token, "two");
        let updated = parse_options(
            ["--service-name".into(), "Agent".into(), "--interval".into(), "9".into()],
            None,
            Some(&saved),
        )
        .unwrap();
        assert_eq!(updated.interval, 9);
        assert_eq!(updated.token, "two");
        let enabled = active(saved).unwrap();
        assert_eq!(enabled.len(), 1);
        assert_eq!(enabled[0].token, "one==");
        assert_eq!(enabled[0].ifaces.spec(), "Ethernet");
        assert_eq!(enabled[0].interval, 7);
    }

    #[tokio::test]
    async fn two_connections_authenticate_independently_and_stop_together() {
        use tokio::net::TcpListener;
        use tokio_tungstenite::tungstenite::handshake::server::Request;
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let mut profiles = Profiles::new();
        for name in ["one", "two"] {
            let mut config = legacy(name);
            config.insert("MONITOR_SERVER".into(), format!("http://{}", listener.local_addr().unwrap()));
            insert(&mut profiles, name, config, true, false).unwrap();
        }
        let (tx, rx) = watch::channel(false);
        let task = tokio::spawn(run(active(profiles).unwrap(), rx));
        let check = async {
            let mut tokens = Vec::new();
            let mut sockets = Vec::new();
            for _ in 0..2 {
                let (stream, _) = listener.accept().await.unwrap();
                let socket = tokio_tungstenite::accept_hdr_async(stream, |request: &Request, response| {
                    tokens.push(request.headers()["authorization"].to_str().unwrap().to_owned());
                    Ok(response)
                })
                .await
                .unwrap();
                sockets.push(socket);
            }
            tokens.sort();
            assert_eq!(tokens, ["Bearer one", "Bearer two"]);
            for socket in &mut sockets {
                for method in ["hello", "report"] {
                    let message = socket.next().await.unwrap().unwrap();
                    let body: serde_json::Value = serde_json::from_str(message.to_text().unwrap()).unwrap();
                    assert_eq!(body["method"], method);
                }
            }
            tx.send(true).unwrap();
            task.await.unwrap().unwrap();
        };
        tokio::time::timeout(Duration::from_secs(20), check).await.unwrap();
    }
}
