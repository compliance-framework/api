package oscal

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log"
	"os"
	"path"

	"github.com/google/uuid"
	"github.com/spf13/cobra"
	"go.uber.org/zap"
	"gorm.io/gorm"

	"github.com/compliance-framework/api/internal/api/handler/oscal"
	"github.com/compliance-framework/api/internal/config"
	"github.com/compliance-framework/api/internal/oscal/importer"
	"github.com/compliance-framework/api/internal/service"
)

func newImportCMD() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "import",
		Short: "Import OSCAL data into the system",
		Long:  "This command allows you to import OSCAL data such as catalogs, profiles, and system security plans into the compliance framework configuration service.",
		Run:   importOscal,
	}

	cmd.Flags().StringArrayP("file", "f", []string{}, "File or directory to import")
	failOnError(cmd.MarkFlagRequired("file"))

	return cmd
}

// newImporter returns the shared importer configured as the CLI uses it: re-importing a
// stored UUID updates it from the file, as `ccf oscal import` always has. validation is
// CCF_OSCAL_IMPORT_VALIDATION; domainEvents records, with an imported SSP, that its
// components changed (config.EffectorDomainEvents).
func newImporter(db *gorm.DB, sugar *zap.SugaredLogger, validation string, domainEvents bool) *importer.Importer {
	return importer.New(db, importer.Options{
		Validation:   validation,
		Existing:     importer.UpdateExisting,
		DomainEvents: domainEvents,
		SyncProfileControls: func(db *gorm.DB, id uuid.UUID) error {
			_, err := oscal.SyncProfileControls(db, id)
			return err
		},
		Logger: sugar,
	})
}

func failOnError(err error) {
	if err != nil {
		panic(err)
	}
}
func importOscal(cmd *cobra.Command, args []string) {
	zapLogger, err := zap.NewProduction()
	if err != nil {
		log.Fatalf("Can't initialize zap logger: %v", err)
	}
	sugar := zapLogger.Sugar()
	defer func() {
		_ = zapLogger.Sync() // Flushes buffer, if any. We ignore errors here (that are commonly-seen) as distracting and not of note.
	}()

	config := config.NewConfig(sugar)

	files, err := cmd.Flags().GetStringArray("file")
	if err != nil {
		panic(err)
	}

	db, err := service.ConnectSQLDb(context.Background(), config, sugar)
	if err != nil {
		panic("failed to connect database")
	}

	imp := newImporter(db, sugar, config.OSCALImportValidation(), config.EffectorDomainEvents())
	var errs error
	for _, f := range files {
		systemFile, err := os.Open(f)
		if err != nil {
			errs = errors.Join(errs, err)
			sugar.Errorw("Failed to open import path", "path", f, "error", err)
			continue
		}

		if err := importFile(imp, sugar, systemFile); err != nil {
			errs = errors.Join(errs, err)
		}
	}
	if errs != nil {
		sugar.Fatalw("Import finished with errors", "error", errs)
	}
}

// importFile imports a file, or every file of a directory.
func importFile(imp *importer.Importer, sugar *zap.SugaredLogger, f *os.File) error {
	info, err := f.Stat()
	if err != nil {
		panic(err)
	}

	if info.IsDir() {

		files, err := os.ReadDir(f.Name())
		if err != nil {
			return err
		}

		// Import every entry even when one fails, and report the failures
		// together so a bad file surfaces in the exit status without
		// aborting the rest of the directory.
		var errs error
		for _, dirFile := range files {
			if dirFile.Name()[0:1] == "." {
				continue
			}

			// Join against the path the directory was opened with (f.Name()),
			// not its base name (info.Name()), so nested directories resolve.
			systemFile, err := os.Open(path.Join(f.Name(), dirFile.Name()))
			if err != nil {
				errs = errors.Join(errs, err)
				continue
			}
			defer func() {
				err := systemFile.Close()
				if err != nil {
					sugar.Error("failed to close system file", "err", err)
				}
			}()

			if err := importFile(imp, sugar, systemFile); err != nil {
				errs = errors.Join(errs, err)
			}
		}

		return errs
	}

	return importDocuments(imp, sugar, f)
}

// importDocuments imports the OSCAL document in a single file with the shared importer, and
// logs the problems schema validation found in it.
func importDocuments(imp *importer.Importer, sugar *zap.SugaredLogger, f *os.File) error {
	sugar.Infow("Importing file", "file", f.Name())

	data, err := io.ReadAll(f)
	if err != nil {
		sugar.Errorw("Failed to read file", "file", f.Name(), "error", err)
		return err
	}

	res, err := imp.Import(data)
	for _, p := range res.Problems {
		sugar.Warnw("OSCAL validation problem", "file", f.Name(), "pointer", p.String())
	}
	var unsupported *importer.UnsupportedError
	if errors.As(err, &unsupported) {
		// A directory can hold other JSON files: skip them without failing the import.
		sugar.Errorw("Failed to import OSCAL document: "+err.Error(), "file", f.Name())
		return nil
	}
	if err != nil {
		sugar.Errorw("Failed to import file", "type", res.Type, "title", res.Title, "file", f.Name(), "error", err)
		return fmt.Errorf("%s: %w", f.Name(), err)
	}
	action := "Updated"
	if res.Created {
		action = "Created"
	}
	sugar.Infow("Successfully "+action+" "+res.Type, "title", res.Title, "file", f.Name(), "problems", len(res.Problems))
	return nil
}
