# filebrowser users reset2fa

Remove the two-factor authentication of a user

## Synopsis

Remove the two-factor authentication of a user who lost both the phone
and the recovery codes. Administrators can also do it from the web
interface, so this is for when none of them can log in.

If it is required for the user, it has to be set up again at the next
login.

```
filebrowser users reset2fa <id|username> [flags]
```

## Options

```
  -h, --help   help for reset2fa
```

## Options inherited from parent commands

```
  -c, --config string     config file path
  -d, --database string   database path (default "./filebrowser.db")
```

## See Also

* [filebrowser users](filebrowser-users.md)	 - Users management utility

