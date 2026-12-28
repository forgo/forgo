# Shell Completions for forgo

## Bash

### Per-session (temporary)

```bash
source completions/forgo.bash
```

### Persistent — user-level

Add the source line to your `~/.bashrc` (or `~/.bash_profile` on macOS):

```bash
echo 'source /path/to/forgo-auth/completions/forgo.bash' >> ~/.bashrc
```

### Persistent — system-wide

Copy the script into the system completions directory:

```bash
# Linux
sudo cp completions/forgo.bash /etc/bash_completion.d/forgo

# macOS (Homebrew)
cp completions/forgo.bash "$(brew --prefix)/etc/bash_completion.d/forgo"
```

## Zsh

### Per-session (temporary)

```zsh
source completions/forgo.zsh
```

### Persistent — via fpath

Place the file in a directory that is part of your `$fpath` and name it `_forgo`:

```zsh
# Create a local completions directory if you don't have one
mkdir -p ~/.zsh/completions
cp completions/forgo.zsh ~/.zsh/completions/_forgo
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
cp completions/forgo.zsh ~/.oh-my-zsh/completions/_forgo
exec zsh
```
