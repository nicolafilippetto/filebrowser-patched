package cmd

import (
	"fmt"

	"github.com/spf13/cobra"

	"github.com/filebrowser/filebrowser/v2/users"
)

func init() {
	usersCmd.AddCommand(usersReset2faCmd)
}

var usersReset2faCmd = &cobra.Command{
	Use:   "reset2fa <id|username>",
	Short: "Remove the two-factor authentication of a user",
	Long: `Remove the two-factor authentication of a user who lost both the phone
and the recovery codes. Administrators can also do it from the web
interface, so this is for when none of them can log in.

If it is required for the user, it has to be set up again at the next
login.`,
	Args: cobra.ExactArgs(1),
	RunE: withStore(func(_ *cobra.Command, args []string, st *store) error {
		var (
			user *users.User
			err  error
		)
		if username, id := parseUsernameOrID(args[0]); username != "" {
			user, err = st.Users.Get("", false, username)
		} else {
			user, err = st.Users.Get("", false, id)
		}
		if err != nil {
			return err
		}

		if err := st.TwoFactor.Reset(user.ID); err != nil {
			return err
		}
		fmt.Printf("two-factor authentication of %s removed\n", user.Username)
		return nil
	}, storeOptions{}),
}
