# Shell Completions for forgo-auth

## Bash

### Per-session (temporary)

```bash
source completions/forgo-auth.bash
```

### Persistent — user-level

Add the source line to your `~/.bashrc` (or `~/.bash_profile` on macOS):

```bash
echo 'source /path/to/forgo-auth/completions/forgo-auth.bash' >> ~/.bashrc
```

### Persistent — system-wide

Copy the script into the system completions directory:

```bash
# Linux
sudo cp completions/forgo-auth.bash /etc/bash_completion.d/forgo-auth

# macOS (Homebrew)
cp completions/forgo-auth.bash "$(brew --prefix)/etc/bash_completion.d/forgo-auth"
```

## Zsh

### Per-session (temporary)

```zsh
source completions/forgo-auth.zsh
```

### Persistent — via fpath

Place the file in a directory that is part of your `$fpath` and name it `_forgo-auth`:

```zsh
# Create a local completions directory if you don't have one
mkdir -p ~/.zsh/completions
cp completions/forgo-auth.zsh ~/.zsh/completions/_forgo-auth
```

Add the directory to `fpath` **before** `compinit` in your `~/.zshrc`:

```zsh
fpath=(~/.zsh/completions $fpath)
autoload -Uz compinit && compinit
```

Then start a new shell or run:

```zsh
autoload -Uz compinit && compinit
```

### Persistent — via Oh My Zsh

If you use Oh My Zsh, copy the file into its completions directory:

```zsh
cp completions/forgo-auth.zsh ~/.oh-my-zsh/completions/_forgo-auth
exec zsh
```
