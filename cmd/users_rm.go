package cmd

import (
	"fmt"

	"github.com/spf13/cobra"
)

func init() {
	usersCmd.AddCommand(usersRmCmd)
}

var usersRmCmd = &cobra.Command{
	Use:   "rm <id|username>",
	Short: "Delete a user by username or id",
	Long:  `Delete a user by username or id`,
	Args:  cobra.ExactArgs(1),
	RunE: withStore(func(_ *cobra.Command, args []string, st *store) error {
		username, id := parseUsernameOrID(args[0])
		if username != "" {
			user, err := st.Users.Get("", false, username)
			if err != nil {
				return err
			}
			id = user.ID
		}

		if err := st.Users.Delete(id); err != nil {
			return err
		}
		if err := st.TwoFactor.Delete(id); err != nil {
			return err
		}
		fmt.Println("user deleted successfully")
		return nil
	}, storeOptions{}),
}
